# Halo2 KZG/BN254 SHPLONK 廃止・Pasta IPA / Goldilocks FRI 移行 evidence（#121）

- 対象 branch rule:
  `.agent/rules/branch/121-security-設計実装-halo2-kzgbn254-shplonk-の廃止と-pasta-ipafri-への移行.mdc`
- 関連: [ADR-0130](../adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md) /
  [移行ガイド](halo2-kzg-migration-guide.md) /
  [docs/halo2-kzg.md](../halo2-kzg.md) /
  [docs/zakura.md](../zakura.md) /
  [docs/plonky3.md](../plonky3.md)
- 位置づけ: **experimental / 未監査 / production-blocked。**
  本書はローカル設計調査・既存実装の確認・統合後に記入する検証結果の置き場である。
  実行していないテスト・未統合の example・未計測の性能値を PASS として扱わない。

> **記入方針:** §1–§5 はソース・fixture・依存資料の静的調査と既存ドキュメントの
> 履歴値、§6 は統合後に実際に実行したコマンド、終了 status、ケース数、実測値、
> pinned digest の記録である。未実行項目は明示し、PASS と扱わない。

## 1. 環境・toolchain

- 作業環境: 開発用 Docker コンテナ内 Ubuntu（native Linux、既存開発イメージは
  x86_64）。ローカル fixture / toolchain のみを使用し、Docker daemon・入れ子コンテナ・
  GitHub Actions・外部 runner・Browser/JS/ICP/mobile runtime は使用しない。
- pinned toolchain（[`ci/toolchain.env`](../../ci/toolchain.env)、正本）:
  - Rust / Cargo: `1.99.1`（`RUST_TEST_VERSION`）
  - Nim: `2.2.12`（`NIM_TEST_VERSION`）
  - WASI SDK: `35`（`WASI_SDK_TEST_VERSION`、tarball `35.0`、
    LLVM `23.1.6`、SHA-256 `92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72`）
  - Wasmer: `7.6.0`（`WASMER_TEST_VERSION`、SHA-256
    `82f7efcd2af16a79498d2edde4ea1b6588440c88e7ec82560feea92f6fd5c417`）
- 設計調査（K0/K3 のソース・fixture・Cargo.lock 確認）は静的調査として実施し、
  新 profile の実装・Native/WASI/Bare 検証・legacy 回帰は統合後に §6 のとおり実行した。
  既存 R10.5 legacy delta の履歴値（Native 114 / WASI 110）は維持・再実行結果を §6.5 に
  記録する。新 profile / Plonky3 AIR / 性能の実測は §6.2–§6.5 に記録する。

## 2. K0 inspection（現行 legacy v1 profile）

### 2.1 実装箇所

| 対象 | パス | 確認内容 |
|---|---|---|
| Rust C ABI / profile | `rustcrypto-ffi/src/halo2.rs` | profile doc 1–15、magic/length/limit 定数 78–87、防御上限 92–96、Fq/Fr 変換 98–118、G1/G2 検査 120–155、params parser 157–168、protocol shape 検査 180–297、VK parser 299–361、instances parser 363–414、verify 442–521、validate 523–562、export 565–616 |
| 点符号化 | `rustcrypto-ffi/src/bn254.rs` | G1 `g1_from_bytes` 59–77、G2 `g2_from_bytes` 79–95（canonical Fq、all-zero は `allow_infinity` 時のみ identity、非無限点は on-curve + prime-order subgroup） |
| Nim wrapper | `src/rustcrypto/algorithm/halo2.nim` | opt-in guard 1–2、validate helpers 11–33、verify 35–80（`false` は verification failed のみ、malformed は `ValueError`） |
| Nim raw FFI | `src/rustcrypto/algorithm/ffi/halo2_kzg.nim` | guard 4–5、`linkRustCryptoArchive("halo2_kzg")` 9、raw import 11–32 |
| single fixture generator | `rustcrypto-ffi/examples/halo2_fixture.rs` | `K=8` 23、circuit/configure/synthesize 25–63、setup 92–106、proof 108–125、params/VK/instances 符号化 127–156 |
| multi fixture generator | `rustcrypto-ffi/examples/halo2_fixture_multi.rs` | `K=10` / `ROWS=256` / `VALUES_PER_INSTANCE=2` 42–46、circuit 48–157、gate `b = 2a` 113–118、instance 拘束 149–155、seeded SRS 189–191、native verify 235–251、符号化 253–281 |
| Rust integration tests | `rustcrypto-ffi/tests/halo2_multi_fixture.rs`、`rustcrypto-ffi/tests/halo2_robustness.rs` | multi fixture layout/verify/negative 53–116、robustness 118–747（2000 iteration bounded mutation fuzz 676–722、mutated protocol query regression 736–747） |
| Nim tests | `tests/algorithm/test_halo2.nim`、`test_halo2_multi.nim`、`test_halo2_umbrella.nim` | single 27–285、multi 46–76、umbrella export 20–31 |
| fixtures | `tests/fixtures/halo2_kzg_bn254_v1.hex`、`tests/fixtures/halo2_kzg_bn254_multi_v1.hex` | 実測 byte 長・instance shape は §2.3 |
| archive ownership | `rustcrypto-ffi/tools/archives.json` | `halo2_kzg` entry 534–548: files `["src/halo2.rs"]`、`optional: true`、forbidden prefixes `rustcrypto_halo2_ipa_` / `rustcrypto_groth16_bn254_prove`、`-lm` |
| Cargo feature / examples | `rustcrypto-ffi/Cargo.toml` | `default = ["full"]` 144、`full` 148–189 は BN254 dependency を含まない、`bn254-legacy` 190–206 が `halo2-axiom` / `snark-verifier` 等を opt-in、halo2 fixture/verify examples は `required-features = ["bn254-legacy"]`（478/482/534 付近） |

### 2.2 v1 profile の固定表

| 種別 | 現行 v1 仕様（変更しない） |
|---|---|
| Implementation | `snark-verifier` 0.2.7 over vendored `halo2-axiom` 0.5.3（`KzgAs<Bn254, Bdfg21>`、`KzgDecidingKey<Bn254>`） |
| Curve / field | BN254 `Fr` / `Fq` |
| PCS / multi-open | KZG universal SRS / SHPLONK (`Bdfg21`) |
| Fiat-Shamir | halo2 `Blake2bRead` / `Blake2bWrite`、`b"Halo2-Transcript"`、64-byte challenges |
| params | 328 bytes: `RCH2P1\0\0` + `[1]_1` G1 64B + `[1]_2` G2 128B + `[tau]_2` G2 128B |
| VK | `RCH2V1\0\0` + `protocol_len` u32 BE (1..=2 MiB) + `bincode` 1.3.3 fixed-int `PlonkProtocol<G1Affine>`（2 MiB limit、trailing bytes 拒否） |
| instances | `RCH2I1\0\0` + `column_count` u32 BE (<=64) + 各列 `value_count` u32 BE + canonical BE `Fr` × count。合計値数 <= `2^20`、trailing bytes 拒否 |
| proof | halo2 `Blake2bWrite` raw SHPLONK bytes、上限 16 MiB、counting reader で trailing bytes 拒否 |
| protocol shape 検査 | `domain_as_witness` 拒否、chunk_degree 1..=2^20、evaluation/query <= 2^20、witness/challenge 合計 <= 2^20、preprocessed <= 4096、instance columns <= 64、instance values <= `2^20`、duplicate evaluation/query key 拒否、query poly index / rotation <= 4096、accumulator index 範囲、preprocessed / instance_committing G1 の on-curve/subgroup |

### 2.3 SRS point checks と観測事項

- params parser は 328 bytes と magic を先に検査し、`[1]_1` / `[1]_2` / `[tau]_2` の
  各座標を 32-byte canonical big-endian `Fq` として読み、G2 は `c0 || c1` の順で
  `Fq2` を構成する（`src/halo2.rs:98-168`）。
- `halo_g1_from_be` / `halo_g2_from_be` はまず arkworks 側
  `crate::bn254::{g1_from_bytes,g2_from_bytes}(bytes, true)` を通し、その後
  halo2curves 側で on-curve と `is_torsion_free()` を確認する（`src/halo2.rs:120-155`、
  `src/bn254.rs:59-95`）。
- **観測事項（現行実装の正確な挙動）:** 両 helper は `allow_infinity = true` で呼ばれ、
  all-zero 入力時に identity を返す分岐を持つ（`src/bn254.rs:66-71` / `85-90`、
  `src/halo2.rs:123-125` / `138-140`）。したがって現行 v1 parser は params 内の
  all-zero 点符号化を identity として**受理する**。旧 `docs/halo2-kzg.md` の
  「infinity is rejected」という記述は実装と一致しないため、本書作成時に
  `docs/halo2-kzg.md` を実装に合わせて訂正した。非ゼロ点は canonical Fq、
  on-curve、prime-order subgroup を要求し、失敗時は
  `RUSTCRYPTO_ERR_INVALID_CURVE_POINT` (21)。params parser の長さ/magic 不一致は
  `RUSTCRYPTO_ERR_INVALID_LENGTH` (9)（`src/halo2.rs:157-168`）。

### 2.4 fixtures の instance shape / bounds（実測）

fixture file の SHA-256 と値 byte 長は本タスクで `sha256sum` / Python により確認した。

| fixture | file SHA-256 | PARAMS | VK (protocol) | PROOF | INSTANCES | instance shape / bounds |
|---|---|---|---:|---:|---:|---:|---|
| `halo2_kzg_bn254_v1.hex` | `865229684553fa75929f877666c3b562262a9171c96e05962c3dfae055e2044e` | 328 B | 1,524 B (1,512 B) | 544 B | 48 B | `RCH2I1`, 1 column × 1 value `[42]`、`k=8`、advice 1 列 + equality |
| `halo2_kzg_bn254_multi_v1.hex` | `8f61c17fb331ff7f2965cf4f0b00eb2949ad0fef06cd4dfea0865fdba27cafd9` | 328 B | 2,784 B (2,772 B) | 960 B | 148 B | `RCH2I1`, 2 columns × 2 values: col0 `[1, 2]`、col1 `[2, 4]`、`k=10`、advice 2 列、256 constrained rows、gate `advice1 = 2 * advice0`、最初の 2 行を各 instance 列へ equality 拘束 |

- 両 fixture の SRS は `StdRng::seed_from_u64(7)`（single）/ `17`（multi）で生成した
  **test-only / insecure** な KZG SRS である（`halo2_fixture.rs:5,92-94`、
  `halo2_fixture_multi.rs:16-17,189-191`）。本番・新規資産に使用してはならない。
- multi generator は出力前に halo2-axiom native `verify_proof` を実行する
  （`halo2_fixture_multi.rs:235-251`）。PROOF は fresh seed の proof randomness を
  含むため、再生成すると byte 一致しない（`docs/halo2-kzg.md:156-158`）。
- single fixture の instance は 12 + 4 + 32 = 48 B、multi fixture は
  12 + 2 * (4 + 2 * 32) = 148 B（`test_halo2_multi.nim:11-12,53-63`）。

### 2.5 error statuses と Nim API の契約

| 条件 | raw C ABI status | Nim `Halo2KzgBn254.verify` | Nim validate helpers |
|---|---|---|---|
| 正例 | `0` OK | `true` | `true` |
| structurally valid だが proof 不成立 | `8` VERIFICATION_FAILED | `false` | — |
| params 長さ/magic 不一致、zero-length、instances truncation/trailing | `9` INVALID_LENGTH | `ValueError` | `false` |
| params 内の非 canonical Fq / 点エラー | `21` INVALID_CURVE_POINT（`parse_params` が map） | `ValueError` | `false` |
| instances 内の非 canonical `Fr`、32 bytes 以外 | `20` INVALID_FIELD_ELEMENT | `ValueError` | `false` |
| proof zero-length / oversized / read 失敗 / trailing bytes | `22` INVALID_PROOF_FORMAT | `ValueError`（長さ検査）または `false`（verify 失敗）/ raise（status 22） | — |
| VK 長さ/magic/protocol 長/deserialize/shape/点エラー | `23` INVALID_VERIFYING_KEY | `ValueError` | `false` |
| instance 列数 >64、合計値数超過、VK の `num_instance` と列数/列長不一致 | `24` INVALID_PUBLIC_INPUT_COUNT | `ValueError` | `false` |
| NULL pointer + non-zero length | `3` NULL_INPUT_WITH_DATA | `ValueError` | `false` |
| 内部 panic | `-1`/PANIC（`catch_unwind`。wasm `panic=abort` では入力検査が先） | `ValueError` | `false` |

- 根拠: `src/halo2.rs:365-414,442-521,554-562`、`src/rustcrypto/algorithm/halo2.nim:11-80`、
  `tests/algorithm/test_halo2.nim:129-285`、
  `rustcrypto-ffi/tests/halo2_robustness.rs:118-563`。
- Nim `validatePublicInstances` の上限は `Halo2KzgBn254MaxProofLen` (16 MiB) を
  使う（`src/rustcrypto/algorithm/halo2.nim:29`、元 too-large 値は Rust 側
  `read_blob` で `INVALID_LENGTH` になる）。既存 wire の意味・実装は変更していない。

### 2.6 0.4.0 legacy opt-in / 標準 bundle 除外（既実装の確認）

- `rustcrypto-ffi/Cargo.toml:144-206`: `default = ["full"]`、`full` は
  `bn254-legacy` / `bn254-field-only` を含まず、`bn254-legacy` が
  `halo2-axiom` / `snark-verifier` 等を opt-in する。
- `rustcrypto-ffi/tools/archives.json:534-548`: `halo2_kzg` は `optional: true`。
- `src/rustcrypto/algorithm/halo2.nim:1-2` と
  `src/rustcrypto/algorithm/ffi/halo2_kzg.nim:4-5`: `-d:rustcryptoBn254Legacy` なしで
  compile-time fail closed。
- `ci/test_bn254_legacy_optin.sh:125,190-208`: legacy opt-in bundle の 9 archive に
  `halo2_kzg` と `rustcrypto_halo2_kzg_bn254_` root が含まれることを検査。
- `ci/test_migration_priority.sh:342-363,515-530,574-635,659-672,738-758`:
  `halo2_kzg` の `optional=true`、fresh standard manifest / archive / tarball に
  BN254 archive が無いこと、legacy/field-only opt-in gate を fail-closed で検査。
- `ci/bn254_legacy_files.txt:20`: `rustcrypto-ffi/src/halo2.rs` を frozen legacy
  allowlist に保持（新規 BN254 coupling は拒否される）。
- 既存の legacy proof parser / VK codec / Nim API の意味・wire は本 Issue で変更
  していない。vendored `halo2-axiom` patch も維持する。

## 3. K3 dependency evidence（BLS12-381 KZG 不採用の根拠）

### 3.1 pinned versions / checksums（`rustcrypto-ffi/Cargo.lock` 確認）

| crate | version | source / checksum | 備考 |
|---|---|---|---|
| `snark-verifier` | 0.2.7 | registry checksum `8922663c4862f3ed772789c0071cc1d33b35a7512ebf29a9a55e065772cb224f` | `rustcrypto-ffi/Cargo.lock:2996` 付近、MIT |
| `halo2-axiom` | 0.5.3 | vendored path `rustcrypto-ffi/third_party/halo2-axiom-0.5.3`（lock に source/checksum なし。registry checksum は `docs/zkp-dependencies.md:367` に `18316396f9bc7dcd6ac1602443ea4f83f2c93fa5abe448a28db3abceb9c7aab3` と記録） | `[patch.crates-io]`、multicore/warning patch |
| `halo2-base` | 0.5.5 | registry checksum `0ae3595065fd35f19fa1aa2ff290b8f268ea7368f19bad21eaed00f822c4d4ab` | `snark-verifier` の依存 |
| `halo2curves-axiom` | 0.7.3 | registry checksum `276d6c463e0e8e70c1a221baae62b670453f6ef851dd1c73f0764e5215fda64d` | `bls12_381` module を含む |
| `bincode` | 1.3.3 | registry checksum `b1f45e9417d87227c7a56d22e471c6206462cba514c7590c09aff4cf6d1ddcad` | legacy protocol encoding |
| `zakura-halo2-proofs` | 4.0.0 | registry checksum `75017874a7c0e2f8f1ffacf5b68ca96951cd4e470f2eb9aa3822becb19453d25` | 新 Pasta IPA 経路（既存 docs/zakura.md 記録） |
| `zakura-halo2-gadgets` / `zakura-halo2-poseidon` | 4.0.0 | checksums `bef6f7773ca5b921daadbe5e9af0c9f79cfcadf06d32ed064f40df2ed852ba59` / `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b` | 新 Pasta IPA 経路 |

### 3.2 local dependency source inspection

- `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/snark-verifier-0.2.7/src/pcs/kzg.rs`:
  `KzgSuccinctVerifyingKey<C: Copy>` 22、`impl<C: CurveAffine>` 27/34 — KZG key 型は
  generic。
- 同 `src/pcs/kzg/accumulation.rs`:
  `KzgAs<M, MOS>` 17、`impl<M, L, MOS> ... M: MultiMillerLoop` 19–22、prover 側
  `M: MultiMillerLoop` 140–143 — accumulation は curve trait generic。
- 同 `src/verifier/plonk.rs`: `PlonkSuccinctVerifier` / `PlonkVerifier` は
  `C: CurveAffine` 39/109/146/174、`PlonkVerifier<AS, AE>` 105。
- `halo2curves-axiom-0.7.3/src/bls12_381/` に `endo.rs` / `fp.rs` / `fp2.rs` /
  `fp6.rs` / `fp12.rs` / `g1.rs` / `g2.rs` / `pairings.rs` 等が存在する。
- しかし `halo2-axiom-0.5.3/Cargo.toml:150-158` は `halo2curves`（package
  `halo2curves-axiom`）の features を `bits` / `bn256-table` / `derive_serde` のみに
  固定し、`halo2-axiom` の KZG 実装テストは BN254 指向である:
  `src/poly/kzg/commitment.rs:366,368,389,391,394`（`Bn256`）、
  `src/poly/kzg/multiopen/shplonk.rs:155`（`bn256::Fr`）、
  `src/plonk/prover.rs:587,614`（`Bn256`）。
- 結論: generic trait 自体は存在するが、pinned `halo2-axiom` の feature / KZG compile
  path / 既存テスト・serialization を BLS12-381 で検証した実績はない。採用には
  未監査 fork / feature / serialization 変更、新しい承認済み SRS ceremony、params
  digest、transcript / subgroup / identity handling、独立監査 evidence、Native / WASI
  verify と Bare Wasm final link の実測が必要だが、すべて不在である。
- 既存 SRS の再利用は禁止。既存の Groth16/BLS12-381（`ark-bls12-381` 0.5.0 +
  `ark-groth16`、`groth16-bls12381` opt-in）は pairing ベースの別 experimental
  profile であり、Halo2 KZG を提供しない。
- 判断: **NOT ADOPTED / unsupported（本 Issue では新規 KZG を実装しない）**。
  KZG interop は必須要件ではなく、失敗・問題時の BN254 rollback も禁止する。

## 4. 設計 / negative test matrix

すべての行は統合後に実行・確認済みである（具体的なコマンド・件数は §6）。

| ケース | old legacy KZG v1 | Pasta IPA external example | Plonky3 AIR example | 状態 |
|---|---|---|---|---|
| 正例 fixture / witness-public 一致 | single/multi fixture（Nim/Rust） | `0x2_1001` x=42 / `0x2_1002` start=1 | public `[1,2,2,4]` | PASS（§6.2/§6.3） |
| tampered proof | `test_halo2.nim` / robustness | `roundtrip` / `instance_proof_validation` / Nim consumer | `tampered_proof_is_rejected` | PASS |
| modified instance / wrong expected public | single/multi tests | per-profile negative tests / Nim consumer | `wrong_public_value_at_each_field_is_rejected_by_prove_and_verify` | PASS |
| instance column count 違い / 列交換 / 長さ違い | `test_halo2.nim`、robustness `rejects_invalid_instance_layout` | descriptor shape + envelope shape mutations / Nim consumer | AIR shape / public count 検査 | PASS |
| wrong `k` | protocol/domain/header binding で拒否 | Zakura header (`VERSION_MISMATCH` 32) / wrapper | descriptor/trace shape | PASS |
| wrong VK / params | VK tamper / SRS tamper tests | `verify_pinned` digest 不一致 / params artifact pin | descriptor digest / revision 不一致 | PASS |
| malformed bincode protocol | robustness protocol header / fuzz | 新 profile は bincode 不使用、旧 KZG bytes 拒否 | 新 profile は bincode 不使用、旧 KZG bytes 拒否 | PASS |
| 非 canonical scalar | `test_halo2.nim` / robustness `INVALID_FIELD_ELEMENT` | `decode_field` + envelope 検査 / Nim consumer | public/witness canonical Goldilocks `< p` | PASS |
| wrong subgroup / identity | params point checks（all-zero identity は §2.3 の現行挙動） | 新 profile は KZG 点なし、旧 params 拒否 | — | PASS |
| trailing bytes / oversize | robustness / Nim tests | envelope strict length / cap / Nim consumer | proof/public codec bounds | PASS |
| 旧 KZG proof/VK/params/instances → 新 IPA/FRI | — | `tests/fixtures.rs` + Nim consumer で拒否 | `legacy_halo2_kzg_fixture_bytes_are_rejected_by_new_plonky3_codec` | PASS |
| 新 IPA/FRI proof → 旧 legacy verifier | `halo2_kzg_migration.rs` で拒否 | 同左（旧↔新分離） | 同左 | PASS |
| constraint-level range decomposition（witness-only でない） | 旧 circuit には該当制約なし（multi は `advice1=2*advice0`） | multi gate/copy 制約 + 既存 range circuit | AIR の 16-bit bit + boolean + 重み付き再構成 constraint | PASS |
| Native / WASI 相互検証 / Bare final link | legacy delta Native 114 / WASI 110（§6.5）、Bare build-only（§6.5） | 新 example の Native/WASI/Bare（§6.2） | 新 AIR の Native/verify-only、Bare はコア Zakura link で担保（§6.3） | PASS |

### 4.1 既存 legacy カバレッジ（記録済み・参照）

- Nim: `tests/algorithm/test_halo2.nim`（単一 fixture、positive/negative、raw NULL/zero/
  oversized、validate helpers）、`test_halo2_multi.nim`（2 列 × 2 値 layout と negative）、
  `test_halo2_umbrella.nim`（umbrella export）。
- Rust: `rustcrypto-ffi/tests/halo2_multi_fixture.rs`（multi layout/verify/tamper/trailing）、
  `rustcrypto-ffi/tests/halo2_robustness.rs`（NULL/zero/oversize/truncated/trailing/
  protocol length/instance layout/non-canonical/params corruption/direct validators/
  2000-iteration mutation fuzz/regression/repeat）。
- R10.5 legacy delta: Native 114 cases / WASI 110 cases PASS（既存 capability table /
  test-migration の記録値）。Bare bn254-legacy final link PASS（217,884 bytes、
  imports 0、実行しない）。
- 旧 `ci/test_halo2_wasm.sh` は Node WASI / Node `WebAssembly` smoke の historical gate
  で、ADR-0126 により superseded。現在の正規入口は Native Nim tests、Wasmer/WASI、
  Bare build/link validation のみ。

## 5. K1 / K4 実装リファレンス（本ドキュメント作成時点）

### 5.1 K1: Pasta/Vesta Fp IPA external ApprovedCircuit example

- crate: `examples/halo2-kzg-migration`（consumer-owned、`publish = false`、
  `crate-type = ["rlib", "staticlib"]`、dependency は
  `rustcrypto-ffi` の `zakura` feature と `zakura-halo2-proofs` 4.0.0）。
- `src/single.rs`: `CIRCUIT_ID = 0x2_1001`、`CIRCUIT_VERSION = 1`、`MIN_K = 8`、
  `MAX_K = 10`、`NAME = "halo2-kzg-single-ipa-migration"`、witness 32B canonical BE
  `Fp`、`INSTANCE_COLUMNS = &[1]`、`CIRCUIT_DIGEST = [0xA1; 32]`。Pasta `Fp` 上の
  advice 1 列 + instance 1 列 + equality。
- `src/multi.rs`: `CIRCUIT_ID = 0x2_1002`、`MIN_K = 10`、`MAX_K = 12`、
  `NAME = "halo2-kzg-multi-ipa-migration"`、witness 32B canonical BE `Fp` `start`、
  `INSTANCE_COLUMNS = &[2, 2]`、`ROWS = 256`、`CIRCUIT_DIGEST = [0xB2; 32]`。
  advice 2 列、`advice1 = 2 * advice0` gate、next-row `advice0[r+1] = advice0[r] + 1`
  gate、row 0/1 の instance equality 拘束。
- `src/ffi.rs`: `external_circuit_ffi!` により
  `zakura_halo2_kzg_single_{prepare,prove,verify,verify_pinned,instances}` と
  `zakura_halo2_kzg_multi_*` を生成。caller-owned buffer / 2 回呼び出し規約、
  process-local handle、VK/PK の永続化なし。
- `src/lib.rs`: 上記 module と consumer 境界を宣言。
- 統合済み成果物: `tests/`（`ffi.rs` / `roundtrip.rs` / `fixtures.rs` /
  `instance_proof_validation.rs` / `descriptor_binding.rs`、11 tests）、
  `examples/export_fixtures.rs`、`tests/fixtures/halo2_kzg_migration/`
  （manifest / proof / instances / vk_digest / params_digest の 8 public files）、
  Nim type-first wrapper + manifest resolver + Native/WASI 共通 consumer、
  `ci/test_halo2_kzg_migration.sh`、`rustcrypto-ffi/tests/halo2_kzg_migration.rs`、
  `ci/test_halo2_kzg_migration_legacy.sh`。
- pinned digest（independently pinned in fixture manifest and gate script）:
  - single (`0x2_1001`): `vk_digest =
    aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d`、
    `params_digest =
    d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`。
  - multi (`0x2_1002`): `vk_digest =
    73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34`、
    `params_digest =
    a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`。
  - fixture proof/instances サイズ: single 1280B / 68B、multi 1920B / 168B。
- 実行結果・Native↔WASI 相互検証・Bare link・負例の詳細は §6.2 に記録する。

### 5.2 K4: Plonky3 external AIR migration example

- 実装パス: `examples/plonky3-external-air/src/halo2_kzg_migration.rs`、
  tests `examples/plonky3-external-air/tests/halo2_kzg_migration.rs`。
- 実装・確認済みの仕様:
  - AIR identity は例示用 id 10 / revision 1、trace 128 rows、21 columns
    （advice0 / advice1 / gate selector / copy selectors / 16-bit range bits）、
    witness は 2 個の canonical little-endian Goldilocks 要素（16 bytes）。
  - application profile `0x5033_0003` / revision 1、Goldilocks、Hiding FRI。
  - public schema `[instance0_value0, instance0_value1, instance1_value0,
    instance1_value1] = [1, 2, 2, 4]`。
  - 先頭行の copy/equality binding、`advice1 = 2 * advice0` gate、明示的な 16-bit
    range decomposition constraint（bit 列の boolean と重み付き再構成を AIR 制約で
    拘束し、witness-only 検査に依存しない）。
  - `AirDescriptor` の source/layout/dependency digest pin、`RCP3AIR2` transcript 束縛。
  - 正例 / negative / constraint-level range negative / descriptor mismatch / 旧 KZG
    bytes 拒否の実行結果は §6.3 に記録する。
- 参照する既存仕様: [Groth16 → Plonky3 migration guide](groth16-to-plonky3-migration.md)、
  [Plonky3 application AIR spec](plonky3-application-spec.md)。

## 6. 統合検証結果（2026-12-16、実行済み）

> 以下はすべて本開発コンテナ内で実行したローカル結果である。GitHub Actions、macOS
> arm64 実機、Browser/JS/ICP/mobile runtime、外部監査・本番承認は実施・主張しない。
> 機密 witness / PK / secret は記録しない。experimental / 未監査 / production-blocked
> を維持する。

### 6.1 実行環境の実測値

- `git rev-parse HEAD`: `86323076fabc6a2166ce3fa290cf6baaa49d79f6` + 本ブランチ作業ツリー
  （AGENTS.md により `git add` / `git commit` は未実行）。
- `rustc --version` / `cargo --version`: `rustc 1.99.1 (58cf8f9c3 2026-10-13)` /
  `cargo 1.99.1 (5f94df478 2026-08-27)`（pinned `1.99.1` 一致）。
- `nim --version`: `Nim Compiler Version 2.2.12 [Linux: amd64]`（pinned `2.2.12` 一致）。
- コンテナ: Ubuntu `26.04.1 LTS`、Linux `7.0.0-42-generic` x86_64、CPU `AMD EPYC Processor
  (with IBPB)` 8 logical CPUs、`/proc/meminfo` `MemTotal=24,604,100 KiB`、cgroup
  `cpu.max=max 100000` / `memory.max=max`（hard quota なし、共有コンテナで CPU pinning
  なし）。
- Wasmer `7.6.0`、WASI SDK `35.0+m`（LLVM/clang `23.1.6-wasi-sdk`）at
  `/tmp/opencode/wasi-sdk` / `/tmp/opencode/wasmer-extract/bin/wasmer`（pinned 一致）。
- `rustcrypto-ffi/Cargo.lock` SHA-256:
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`。
- `examples/halo2-kzg-migration/Cargo.lock` SHA-256:
  `ee11432b058040a602d2e152c4759ab63b436356f808eccf2f7c2eddf15368eb`。
- fixture manifest SHA-256:
  `1e62febae78ffb792c9e6c630113b6fc0f58f3db8638446500be83bdd0dcf92d`。

### 6.2 K1 Pasta IPA example の検証

- `cd examples/halo2-kzg-migration && cargo test --locked --release -- --test-threads=1`:
  **exit 0、11 passed / 0 failed / 0 ignored**（`descriptor_binding` 1、`ffi` 2、
  `fixtures` 3、`instance_proof_validation` 3、`roundtrip` 2）。RCZKURPS params artifact
  検証追加後も `--test fixtures` 3 passed を再実行確認。
- single `0x2_1001`（witness x=42、public `[42]`、k=8、proof 1,280B、instances 68B）:
  正例 verify / verifyPinned、wrong public、wrong witness、wrong k、proof 改ざん /
  切り詰め / trailing / oversize、non-canonical scalar、NULL/sizing/NULL output 契約、
  release / stale handle / double release を確認。fixture SHA-256:
  proof `d87d22a0...2d6b2c`、instances `367e82ff...debb08b`。
- multi `0x2_1002`（witness start=1、public columns `[1,2]` / `[2,4]`、k=10、
  proof 1,920B、instances 168B）: 正例 verify / verifyPinned、256-row gate / next-row
  progression、wrong public、wrong witness、proof 改ざん、instance column count/swap/
  order/length 改変拒否、trailing/truncated/oversize/non-canonical 拒否、release /
  stale handle を確認。fixture SHA-256: proof
  `9c727cce...2f6c38b1`、instances `d04840a0...0634eb29`。
- pinned digest（fixture manifest / gate script / Nim consumer で独立 pin）:
  - single `vk_digest = aed476d7fd21ed9053d6851f55f1e37d26bfe190fae29b29c624ea1c2b1bdf7d`、
    `params_digest = d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`。
  - multi `vk_digest = 73324097f2e73c3b139cdeb22e7aef77800b4bf4cb3f891e30c78c4663dbfb34`、
    `params_digest = a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`。
- `RCZKURPS` params artifact: `registry::params_artifact(8)` /
  `params_artifact(10)` を strict validate / pinned load し、`params_digest` 一致、
  wrong expected digest は `InvalidParameter`、tampered/truncated は
  `InvalidCircuitData` で拒否することを `fixtures.rs` で確認。
- 旧 KZG proof/VK/params/instances → 新 IPA: `fixtures.rs` と Nim consumer が旧
  `RCH2P1` / `RCH2V1` / `RCH2I1` / raw SHPLONK を新 `RCZKURPF` / `RCZKURIN` /
  `RCZKURPS` として拒否し、旧 VK bytes を pinned digest に使うと
  `VerifyingKeyMismatch`、混合 verify も失敗することを確認。
- 新 IPA proof → 旧 legacy verifier: `rustcrypto-ffi/tests/halo2_kzg_migration.rs` が
  `RCZKURPF` / `RCZKURIN` / `RCZKURPS` を旧 params/VK/proof/instances スロットへ入れても
  旧 C ABI が OK / panic を返さず拒否することを確認（3 tests）。
- `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  bash ci/test_halo2_kzg_migration.sh --reuse-prepared`: **exit 0**。
  - fixture manifest: 2 circuits / 8 public fixture files、schema/revision/exact file set/
    bytes/sha256/magic/no-witness/旧 `RCH2` magic 非混入 PASS。
  - core Zakura archive isolation: Native / wasm32-wasip1 とも
    `zakura_halo2_kzg_` roots 不在。
  - Rust tests: 11 passed / 0 failed / 0 ignored。
  - prover staticlib: Native / wasm32-wasip1 とも exact **10 C ABI roots**。manifest
    resolver は target 選択正常、unknown/missing target / bad schema を fail-closed 拒否。
  - 同一 Nim source consumer: Native `--emit` **333 checks / failed 0**、WASI `--emit`
    **333 checks / failed 0**（両 target とも 2 profiles、prove PASS）。Native が WASI
    proof を検証 **331 checks / failed 0**、WASI が Native proof を検証 **331 checks /
    failed 0**。emitted files は各 target 2 件（single 1280B / multi 1920B、RCZKURPF、
    witness なし）。
  - Native↔WASI proof 相互検証: single `0x21001` / multi `0x21002` 両方向 PASS。
  - verify-only staticlib: Native / wasm32-wasip1 / wasm32-unknown-unknown とも 10 roots
    （prove stubs 2、status 27）で forbidden prover/PK/secret-RNG symbol 不在。
  - Bare Wasm final link（**link-only、実行しない**）: **1,265,863 bytes**、SHA-256
    `2a14914a34213628ef7ab7e70bf1d4f288983c24ffd8857f086dade4f334919f`、imports **0**、
    exports **2**（`memory`, `verifyonly_halo2_kzg_probe`）、8 non-prove verifier roots +
    `rustcrypto_zakura_release` 保持、prove stubs GC、forbidden symbol 不在。

### 6.3 K4 Plonky3 AIR example の検証

- `cd examples/plonky3-external-air && cargo test --locked --release
  --test halo2_kzg_migration`: **11 passed / 0 failed**。
- 同 `--features verify-only --test halo2_kzg_migration`: **4 passed / 0 failed**。
- `cargo check --locked --release --features verify-only --lib`: 成功。
- AIR identity `air_id=10` / `air_revision=1`、trace 128 rows / 21 columns、public schema
  `[instance0_value0, instance0_value1, instance1_value0, instance1_value1]`、
  fixture public `[1,2,2,4]`、witness 2 canonical little-endian Goldilocks fields 16B、
  profile `0x5033_0003` / revision 1、Hiding FRI。
- 正例 prove/verify + `check_all_constraints`、symbolic max degree 2 検証、各 public field
  改変拒否、改ざん/切り詰め proof 拒否、copy/equality + `advice1=2*advice0` gate/
  selector schedule 負例、明示的 16-bit range decomposition（bit boolean / 再構成不一致 /
  範囲外 trace 改変）の constraint-level 拒否、witness 範囲改変拒否を確認。
- `AirDescriptor` の identity / schema / shape / source・layout・dependency digest pin、
  `descriptor.digest() == SHA256(RCP3AIR2 manifest)`、他 example AIR と非衝突、descriptor
  改変・shape mismatch・別 identity relabel proof 拒否を確認。
- 旧 KZG single/multi fixture の全 `PARAMS/VK/PROOF/INSTANCES` を新 `RCP3PRF2` /
  `RCP3PUB2` codec が拒否し、旧 `RCH2*` magic と非互換であることを確認。
- target 適用範囲: Native runtime tests は実行済み。Rust example の wasm32-wasip1 /
  wasm32-unknown-unknown compile check は実行済み。新 AIR 自体の WASI/Bare runtime 実行は
  行わず、既存 Plonky3 framework の Native/WASI/Bare gates（`ci/test_plonky3_application.sh`
  等）は本件で変更していない（実行 PASS とは主張しない）。

### 6.4 K3 再確認

- 本 Issue で新規 BLS12-381 KZG 実装・新しい KZG/曲線 crate の追加はない
  （`git diff -- rustcrypto-ffi/Cargo.toml rustcrypto-ffi/Cargo.lock` は空で、
  `rustcrypto-ffi/src` への変更なし）。
- `bash ci/test_migration_priority.sh` の `cargo tree --locked` / feature closure /
  `cargo check` が default/full/minimal+plonky3/minimal+zakura/BLS/wasm2 target で PASSし、
  `snark-verifier` / `halo2-axiom` / `halo2curves-axiom` 等の checksum は既存
  `Cargo.lock` と一致（新しい lock エントリなし）。
- 新 profile は `zakura-halo2-proofs` 4.0.0 / `p3-*` 0.8.0 の既存 pin のみを使用。

### 6.5 K0 / legacy 回帰・Gate C / D

- `bash ci/test_halo2_kzg_migration_legacy.sh`: **exit 0**
  - `lib_halo2`: **117 passed**（`--lib halo2` filter は `halo2*` を含むため
    halo2_ipa / range_lookup 等も含む）
  - `halo2_multi_fixture`: **1 passed**
  - `halo2_robustness`: **12 passed**
  - `halo2_kzg_migration`: **3 passed**
- `bash ci/test_halo2_wasm.sh --native-only <dir>`: **exit 0**（native `halo2_verify`
  fixture smoke `ok` + 上記 K5 legacy Rust gate を実行、wasm archive/symbol 検査は
  S2/S3 委譲の明示表示）。
- `bash ci/test_bn254_legacy_optin.sh`: **exit 0**（legacy bundle 34 archives / 159 roots
  と tarball、Nim legacy consumer、field-only bundle 28 archives / 135 roots と tarball、
  Nim field-only consumer、`test_bn254` 4 cases）。
- `bash ci/test_migration_priority.sh`: **exit 0**（manifest/feature assertions、
  cargo tree normal+build closures (native + wasm32 2 target)、compile checks、
  BN254 allowlist 17 files、archives.json optional 9、Nim guards、direct-import 負例、
  opt-in scripts/ICP manifests、standard manifest 25 archives / 129 roots no BN254、
  fresh standard consumer/tarball、legacy/field-only opt-in gate）。
  この実行では `RUN_PROFILE_TESTS` 未設定のため任意の preferred-profile KAT suite は
  SKIP（既存 #115/#124 記録の範囲。本 Issue の新規 profile tests は上記 6.2–6.3 で実行）。
- `RUSTCRYPTO_TEST_PROFILE=legacy bash ci/test_native.sh`: **exit 0**、legacy delta
  **Native 114 cases PASS / 0 failed**（inventory validation PASS）。
- `tests/wasi/bn254_legacy_suite.nim`（wasm32-wasip1 / Wasmer 7.6.0）: **exit 0**、
  **WASI 110 cases PASS / 0 failed**、wasm 11,492,253 bytes、imports validation PASS。
- Bare legacy final link（#121 K5 で `halo2_kzg` archive + Halo2 KZG 4 symbols と
  `bn254` / `bn254_field` / `common` を追加）: **exit 0**、`wasm32-unknown-unknown`、
  **961,304 bytes**（SHA-256 `a29261351bdb7cab2b0f7cb6d579c0b96c3f5a45c7642eb6dd3ebd7a12e89b32`）、
  imports **0**、exports `memory` + `nim_probe_bn254_legacy`、linked archives に
  `librust_crypto_ffi_halo2_kzg.a` を含み、必須 5 symbols
  （`rustcrypto_bn254_g1_validate` + Halo2 KZG 4 roots）検出、`verify_report.py` PASS
  （link-only、実行しない）。
- fail-closed 契約: 新 gate は tool/toolchain/target/fixture manifest/bytes/sha256/
  magic/root count/forbidden symbol/timeout/0 checks/consumer log 欠落をすべて非 zero で
  拒否する実装であり、resolver の unknown target / missing `--target` / bad schema 負例と
  fixture manifest 破損・consumer fail marker 検証を確認した。時間短縮のための skip、
  `|| true`、代替 runtime fallback はない。
- 性能・メモリ（詳細は
  [`halo2-kzg-migration-benchmark.md`](halo2-kzg-migration-benchmark.md) と
  [`halo2-kzg-migration-benchmark.jsonl`](halo2-kzg-migration-benchmark.jsonl)、
  schema `halo2-kzg-migration-bench-v1`、4 records）:
  - コマンド: `WASI_SDK_PATH=/tmp/opencode/wasi-sdk
    WASMER=/tmp/opencode/wasmer-extract/bin/wasmer HALO2_KZG_BENCH_RUNS=20
    HALO2_KZG_BENCH_WARMUP=2 bash ci/bench_halo2_kzg_migration.sh` → exit 0。
  - Native `RAYON_NUM_THREADS=1` / WASI serial、runs=20 / warmup=2、同一 Nim source:
    - single (`0x2_1001`, k=8, rows=1): Native prepare cold 73.648ms / warm mean
      9.073ms、prove p50/p95 58.836/82.485ms、verify 4.646/7.031ms、verifyPinned
      4.438/14.325ms、invalid 4.915/5.151ms。WASI prepare cold 365.664ms / warm mean
      42.603ms、prove 281.398/342.900ms、verify 22.921/27.338ms、verifyPinned
      21.790/36.135ms、invalid 22.285/25.855ms。
    - multi (`0x2_1002`, k=10, rows=256): Native prepare cold 307.031ms / warm mean
      50.137ms、prove 175.633/218.530ms、verify 12.020/15.915ms、verifyPinned
      11.302/13.992ms、invalid 11.731/14.174ms。WASI prepare cold 1,850.764ms / warm mean
      297.099ms、prove 956.515/1,080.935ms、verify 59.829/74.147ms、verifyPinned
      60.679/76.294ms、invalid 107.853/165.185ms。
    - 全 4 records で warm prove/verify p95 < 5s（参考値、SLO ではない）。
      proof/public/params artifact サイズ: single 1,280 / 68 / 16,516 B、multi 1,920 /
      168 / 65,668 B。VK/PK canonical artifact size は upstream 未提供のため `null`。
    - Native peak RSS 16,908 KiB、Wasmer host peak RSS 156,780 KiB、WASI sampled linear
      memory max single 50 pages (3,276,800 B) / multi 94 pages (6,160,384 B)。WASM
      5,015,453 B、Native binary 24,049,392 B、Native staticlib 68,151,966 B、WASI
      staticlib 23,166,208 B。
    - 全 proof verify / verifyPinned 合格、tampered proof 20/20 拒否、pinned tampered /
      double release 拒否、Native/WASI で statement/digest/size 一致を確認。
- ローカル差分・security review: コア Rust/Cargo feature は未変更（`rustcrypto-ffi/src` /
  `Cargo.toml` / `Cargo.lock` 差分なし）。追加は consumer-owned example / fixture /
  tests / gate / docs のみ。旧 KZG wire/profile は不変、新 profile は旧 bytes を拒否、
  任意 VK bytes import なし、K3 不採用で rollback 禁止、experimental / 未監査 /
  production-blocked を維持している。Browser/Node/JS/ICP/mobile の新設テスト基盤はない。

### 6.6 残課題・未実行範囲

- ローカル Gate A–D の未完了タスク・ブロッカーはない。独立監査・第三者 KAT・本番承認・
  公開 release/tag/asset upload は本 Issue の完了条件外であり未実施。
- 未実行として明示: GitHub Actions 実行、macOS arm64 実機、Browser/Node/JS/ICP/mobile
  runtime 実行、外部実環境 consumer 試験、Bare Wasm の実行（仕様上 build/link-only）。
  `ci/test_migration_priority.sh` の任意 preferred-profile KAT suite は今回の実行で
  `RUN_PROFILE_TESTS` 未設定のため SKIP（既存 #115/#124 の記録範囲）。K4 新 AIR 自体の
  WASI/Bare runtime 実行は行っていない（Native runtime tests + wasm target check まで）。
  これらを PASS として扱わない。
