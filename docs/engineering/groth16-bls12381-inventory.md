# Groth16 / BLS12-381 dependency / ABI / fixture inventory

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **V2-CUTOVER 追記（2026-12-11）:** 本文は codec v1 / profile id 1 の履歴的な
> inventory である。現在は [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md)
> により codec v2 / profile id 2（`RCG16B2P` / `RCG16B2V` / `RCG16B2K`、
> `RCCIRB2`）が正規で、v1 wire は fail closed で拒否される。

対象（履歴）: Branch 119 の experimental Groth16/BLS12-381 profile（codec v1、profile id 1）。
本ファイルは実装時点の棚卸しであり、監査・性能・production 承認の記録ではない。
設計判断は [ADR-0110](../adr/ADR-0110-groth16-bls12381.md) を参照する。

## 1. Dependency inventory

`rustcrypto-ffi/Cargo.lock` に固定された crates.io package。vendored patch はない。
license は crate metadata 上の表記であり、本プロジェクトが法的レビューを
完了した意味ではない。

| crate | version | license | audit status | Cargo feature | 用途 |
|---|---|---|---|---|---|
| `ark-bls12-381` | 0.5.0 | MIT OR Apache-2.0 | **NONE**（独立監査なし） | `groth16-bls12381` | `Bls12_381`、`Fr`、G1/G2、pairing |
| `ark-groth16` | 0.5.0 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381` | Groth16 setup / prove / verify |
| `ark-ec` | 0.5.0 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381` | group / pairing trait |
| `ark-ff` | 0.5.0 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381` | finite field |
| `ark-serialize` | 0.5.0 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381` | checked compressed serialization |
| `ark-r1cs-std` | 0.5.0 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381-prover` | R1CS gadget / `FpVar` |
| `ark-relations` | 0.5.1 | MIT OR Apache-2.0 | **NONE** | `groth16-bls12381` (via `ark-groth16`) and `groth16-bls12381-prover` | constraint system（`Cargo.toml` は `0.5`） |
| `sha2` | 既存 pin | MIT OR Apache-2.0 | 既存方式と同一。個別監査なし | 共通 | circuit / VK digest |
| `chacha20` | 既存 pin | MIT OR Apache-2.0 | 既存方式と同一。個別監査なし | `groth16-bls12381-prover` | prover CSPRNG |
| `rand_core` | 既存 pin | MIT OR Apache-2.0 | 既存方式と同一。個別監査なし | `groth16-bls12381-prover` | host RNG seed |
| `zeroize` | 既存 pin | MIT OR Apache-2.0 | 既存方式と同一。個別監査なし | 共通 | witness 消去 |

lock checksum（確認済み）:

| crate | checksum |
|---|---|
| `ark-bls12-381` 0.5.0 | `3df4dcc01ff89867cd86b0da835f23c3f02738353aaee7dde7495af71363b8d5` |
| `ark-groth16` 0.5.0 | `88f1d0f3a534bb54188b8dcc104307db6c56cdae574ddc3212aec0625740fc7e` |
| `ark-ec` 0.5.0 | `43d68f2d516162846c1238e755a7c4d131b892b70cc70c471a8e3ca3ed818fce` |
| `ark-ff` 0.5.0 | `a177aba0ed1e0fbb62aa9f6d0502e9b46dad8c2eab04c14258a1212d2557ea70` |
| `ark-serialize` 0.5.0 | `3f4d068aaf107ebcd7dfb52bc748f8030e0fc930ac8e360146ca54c1203088f7` |
| `ark-r1cs-std` 0.5.0 | `941551ef1df4c7a401de7068758db6503598e6f01850bdb2cfdb614a1f9dbea1` |
| `ark-relations` 0.5.1 | `ec46ddc93e7af44bcab5230937635b06fb5744464dd6a7e7b083e80ebd274384` |

advisory / RUSTSEC 確認は 2026-12-09 に `cargo audit` を実行済み（下記）。
SBOM 生成は **NOT MEASURED**。上流 crate の監査を wrapper / circuit / FFI /
codec に流用しない。

### 1.1 cargo audit（2026-12-10 修正後）

`cargo-audit 0.23.0`。`rustcrypto-ffi` の初回結果は 9 vulnerabilities /
7 warnings だった。2026-12-10 に以下を更新し、**2 vulnerabilities / 6 warnings**
まで削減した（exit 1。残りは upstream 制約）。

修正済み:

| crate | before | after | 対応 |
|---|---|---|---|
| `bcrypt` | 0.19.1 | 0.19.3 | RUSTSEC-2026-0199 |
| `ctutils` | 0.4.2 | 0.4.9 | RUSTSEC-2026-0385 |
| `serde_json` | 1.0.149 | 1.0.157 | RUSTSEC-2026-0650 / 0659 / 0649 |
| `crypto-bigint` | 0.5.5 | 0.7.12 | `k256` / `p256` / `p384` を 0.14 へ更新し RUSTSEC-2026-0387 を解消 |
| `rsa` | 0.9.10 | 0.10.0 | RUSTSEC-2023-0071（Marvin attack）。API を rsa 0.10 へ移行 |

残存:

| crate | version | advisory | 理由 |
|---|---|---|---|
| `curve25519-dalek` | 4.1.3 | RUSTSEC-2026-0620 | patched は 5.1.0（major）。`bulletproofs` git pin が 4.1.1 を要求し、`ed25519-dalek` 2 / `x25519-dalek` 2 / `hpke` 0.13 も 4 系。全同時更新と bulletproofs の upstream 対応が必要 |
| `tracing-subscriber` | 0.2.25 | RUSTSEC-2025-0055 | `ark-relations 0.5` の optional std dependency。`ark-groth16` / `ark-r1cs-std` の std feature を無効化し default build ではリンクしないが、Cargo.lock には残る。恒久修正は arkworks 0.6 系への移行 |

warning（vulnerability ではない）:
- unmaintained: `bincode`, `clear_on_drop`, `derivative`, `paste`
- yanked: `ark-crypto-primitives 0.5.0`, `spin 0.9.8`
- `pin-project-lite` は 0.2.19 に更新して yanked を解消

新 profile の standalone lockfile（BLS verifier / browser）は各 1 vulnerability
（`tracing-subscriber`、`ark-relations` 経由）。`plonky3-external-air` は別
lockfile のため今回の更新対象外。SBOM は **NOT MEASURED**。
依存更新後、`cargo test --features full --lib` 314 PASS、RSA/P-256/P-384/
secp256k1/Schnorr の Rust/Nim tests、BLS isolation gate を確認済み。

## 2. Feature / archive / ABI inventory

| 項目 | verifier | prover |
|---|---|---|
| Cargo feature | `groth16-bls12381` | `groth16-bls12381-prover`（verifier を含意） |
| `full` への含有 | なし | なし |
| archive ID | `groth16_bls12381` | `groth16_bls12381_prover` |
| archive 属性 | optional | optional、verifier archive に additive |
| Rust module | `rustcrypto-ffi/src/groth16_bls12381.rs` | `rustcrypto-ffi/src/groth16_bls12381_prover.rs` |
| 共通 module | `rustcrypto-ffi/src/groth16_circuit.rs` | 同左 |
| Nim module | `src/rustcrypto/algorithm/groth16_bls12381.nim` | `src/rustcrypto/algorithm/groth16_bls12381_prover.nim` |
| Nim raw FFI | `src/rustcrypto/algorithm/ffi/groth16_bls12381.nim` | `src/rustcrypto/algorithm/ffi/groth16_bls12381_prover.nim` |
| Nim marker | `Groth16Bls12381` | `Groth16Bls12381Prover` / `Groth16Bls12381Circuit` |
| Nim define | `-d:rustcryptoGroth16Bls12381` | 追加で `-d:rustcryptoGroth16Bls12381Prover`（umbrella は non-wasm のみ） |
| system link flags | `-lm` | `-lm` |
| C header | `docs/groth16-bls12381.h` | 同左（prover 宣言は PROVER ONLY） |

### C ABI roots

verifier archive:

- `rustcrypto_groth16_bls12381_verify`
- `rustcrypto_groth16_bls12381_vk_validate`
- `rustcrypto_groth16_bls12381_proof_validate`
- `rustcrypto_groth16_bls12381_vk_digest`
- `rustcrypto_groth16_bls12381_profile_id`
- `rustcrypto_groth16_bls12381_codec_version`

prover archive:

- `rustcrypto_groth16_bls12381_setup`
- `rustcrypto_groth16_bls12381_prove`
- `rustcrypto_groth16_bls12381_key_prepare`
- `rustcrypto_groth16_bls12381_key_release`
- `rustcrypto_groth16_bls12381_prove_prepared`

`groth16_bls12381` の forbidden prefixes は `rustcrypto_groth16_bn254_`、
`rustcrypto_groth16_bls12381_prove`、`rustcrypto_groth16_bls12381_setup`、
`rustcrypto_groth16_bls12381_key_`、`rustcrypto_groth16_bls12381_prove_prepared`、
`rustcrypto_halo2_`、`rustcrypto_bn254_`。`groth16_bls12381_prover` は
`rustcrypto_groth16_bn254_`、`rustcrypto_halo2_`、`rustcrypto_bn254_` を禁止する。
symbol closure は `ci/test_groth16_bls12381.sh` で **PASS**（2026-12-09、Linux x86_64）。

## 3. Wire / profile inventory

| 項目 | 値 |
|---|---|
| scheme | Groth16 |
| curve | BLS12-381（`Bls12_381`） |
| scalar field | BLS12-381 `Fr`、canonical 32-byte big-endian |
| profile id | `1` |
| codec version | `1` |
| proof magic | `RCG16B1P` |
| VK magic | `RCG16B1V` |
| PK magic | `RCG16B1K` |
| circuit IR magic | `RCCIRB1\0` |
| circuit digest domain | `RCG16B1-CIRC-v1\0` |
| proof size | 276 bytes（header 84 + body 192） |
| proof body | `A` G1 48 ‖ `B` G2 96 ‖ `C` G1 48 |
| VK size | `388 + 48 * ic_count` bytes、`ic_count` 1..=4096 |
| VK digest | SHA-256 over whole VK envelope |
| point encoding | arkworks checked compressed（Zcash / `blst` encoding ではない） |
| public inputs | canonical 32-byte BE `Fr`、最大 4095 |
| circuit limits | public 1..=256、private 0..=256、nodes 1024、constraints 32768、circuit 64 KiB |
| PK limit | 16 MiB |

circuit IR の operation は constant / add / mul / equal / range / select。
Poseidon / Merkle root / PRF は revision 1 では `UNSUPPORTED_PROFILE`（27）。

## 4. Fixture inventory

| file | 内容 | status |
|---|---|---|
| `tests/fixtures/groth16_bls12381_v1.hex` | `PROFILE` / `SETUP` / `CIRCUIT` / `VK` / `PROOF` / `INPUTS`（witness は保存しない） | 固定 seed の開発用。**本番ではない** |

fixture の `SETUP=development-fixed-seed-NOT-PRODUCTION`。circuit は
`public[0] = private[0]^2`、public `9`、witness `3`。setup seed は `0x42`、
prove seed は `0x24`（生成 example 内）。本番鍵・ceremony transcript ではない。

| 生成 / 検証用 | 場所 |
|---|---|
| Rust fixture 生成 example | `rustcrypto-ffi/examples/groth16_bls12381_fixture.rs` |
| Rust benchmark example | `rustcrypto-ffi/examples/groth16_bls12381_bench.rs` |
| Nim verifier test | `tests/algorithm/test_groth16_bls12381.nim` |
| Nim prover test | `tests/algorithm/test_groth16_bls12381_prover.nim` |
| Rust unit tests | `groth16_bls12381.rs` / `groth16_circuit.rs` / `groth16_bls12381_prover.rs` の `#[cfg(test)]` |
| wasm / WASI / ICP / browser smoke | `ci/test_groth16_bls12381_web.sh` |
| native benchmark driver | `ci/bench_groth16_bls12381.sh` |
| browser/ICP statistics driver | `ci/bench_groth16_bls12381_targets.sh` |
| Browser/Node prover adapter | `web/groth16-bls12381-prover/` |
| ICP verify-only example | `examples/groth16-bls12381-ic-verifier/` |

これらの script / example は本ブランチで追加されたが、`.github/workflows` への
配線済み（`.github/workflows/test.yml` の `zkp-groth16-bls12381` と `zkp-groth16-bls12381-web`）。実行していない smoke を PASS と
扱わない。

### Native benchmark（measured, 2026-12-09）

`bash ci/bench_groth16_bls12381.sh /tmp/opencode/groth16-bls12381-bench.json 20`
をこの環境で実行した（H1 再測定を含む）。Linux x86_64、rustc 1.99.1、release、runs 20、
warmup 2、fixed seed、hardware model は **NOT RECORDED**。1 public + 4 private の
range-u64 value conservation synthetic circuit。

| metric | value |
|---|---:|
| setup | 2,237.793014 ms |
| prove p50 | 6,549.864543 ms |
| prove p95 | 10,042.174438 ms |
| prove mean | 6,867.861647 ms |
| verify p50 | 10.865597 ms |
| verify p95 | 27.826618 ms |
| verify mean | 13.622206 ms |
| proof | 276 bytes |
| VK | 484 bytes |
| PK | 1,250,642 bytes |
| prepare (cold) | 3,307.350983 ms |
| prove_prepared p50 / p95 | 389.378624 / 477.589116 ms |
| compatibility prove (key bytes) mean | 4,004.066909 ms（3 samples） |

desktop warm p95 `prove <= 5 s` は prepared-key API で **MET**（0.478 s）、
旧 bytes API では **EXCEEDED**（3 sample 平均 4.0 s）。別 run の G2 smoke では
browser Worker / Node / WASI / local PocketIC を実行し、ICP verifier は
261,254,176–261,399,467 instructions（複数 smoke、5B target 内）。mobile は **NOT MEASURED**。
詳細、仮説、再現性の限界は
[benchmark doc](groth16-bls12381-benchmark.md) を参照する。数値は production
承認ではなく、security 制約を緩めた結果でもない。

## 5. Commands

以下は棚卸し時点のコマンド例である。`ci/bench_groth16_bls12381.sh` は
2026-12-09 に 1 回実行し、結果を
[benchmark doc](groth16-bls12381-benchmark.md) に記録した。G2 smoke の結果も同 doc の
section 4 に記録した。mobile 等の未実行項目は **NOT MEASURED**。実行した場合は
commit、toolchain、target、結果を
追記する。

```sh
# Rust unit tests
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features --features groth16-bls12381 --lib groth16_bls12381
cargo test --locked --no-default-features --features groth16-bls12381-prover --lib groth16_bls12381

# fixture 再生成（test-only）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover --example groth16_bls12381_fixture -- \
  ../tests/fixtures/groth16_bls12381_v1.hex

# archive 生成（feature を明示）
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381"
python3 tools/build_archives.py --target linux-x86_64 --profile release

# Nim
cd /application
nim c -r tests/algorithm/test_groth16_bls12381.nim
nim c -r tests/algorithm/test_groth16_bls12381_prover.nim

# wasm / WASI / ICP / browser smoke（2026-12-09 に実行済み。結果は benchmark doc section 4）
bash ci/test_groth16_bls12381_web.sh
# native setup/prove/verify 計測（2026-12-09 に 1 回実行済み。結果は benchmark doc）
bash ci/bench_groth16_bls12381.sh /tmp/opencode/groth16-bls12381-bench.json 20

# advisory（2026-12-09 実行済み。結果は 1.1）
cargo audit
```

## 6. Known gaps

- External implementation vector: [groth16-bls12381-snarkjs-vector.md](groth16-bls12381-snarkjs-vector.md) (snarkjs 0.7.6 / circom 2.2.3, PASS).

- CI workflow / archive isolation gate は配線済み（`zkp-groth16-bls12381` /
  `zkp-groth16-bls12381-web`）。
- macOS / mobile / 他 hardware の build・test・性能は未測定。wasm32（unknown/wasip1）の
  build/check と browser/ICP smoke は 2026-12-09 に実施済み。
- native の性能は単一 machine・fixed seed・hardware NOT RECORDED の開発用測定のみ。
  prepared-key API の warm p95 は `<= 5 s`、旧 bytes API は EXCEEDED。
- `cargo audit` は 2 vulnerabilities まで削減済み（残りは upstream 制約）。
  SBOM は未測定。
- 独立監査・第三者レビューは **NONE**。
- 本番 ceremony / 承認済み鍵 provenance は **NONE**。
- `ark-relations` は lock で 0.5.1。ADR / docs では 0.5 系として扱う。
