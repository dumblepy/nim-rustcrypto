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
> 履歴値、§6 は 2026-12-16 に実行した旧 revision（IPA v1 / FRI rev1）の履歴証跡、
> §7 は 2026-12-17 再監査の現行 revision（IPA multi v2 / FRI AIR (10,2) rev2）の
> 最終検証結果である。未実行項目は明示し、PASS と扱わない。現行の PASS 証跡には §7
> のみを使用し、§6 の旧値を流用しない。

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
  新 profile の実装・Native/WASI/Bare 検証・legacy 回帰は §6（2026-12-16 旧 revision
  履歴）と §7（2026-12-17 再監査の現行 v2/rev2）のとおり実行した。既存 R10.5 legacy
  delta の履歴値（Native 114 / WASI 110）は維持し、§7 で再実行結果を記録する。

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

## 5. K1 / K4 実装リファレンス（2026-12-16 時点の旧 v1/rev1 履歴。現行は §7）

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

## 6. 統合検証結果（2026-12-16、実行済み・旧 revision の履歴）

> **履歴注記:** 本節は 2026-12-16 時点の IPA v1 / FRI rev1（multi `0x2_1002` version 1、
> FRI AIR `(10,1)`、旧 fixture 値）に対する検証記録であり、2026-12-17 再監査で新 revision
> の検証をやり直した。現行の PASS 証跡は §7 を参照し、本節の件数・サイズ・digest・
> 測定値を現行値として流用しない。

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

## 7. 2026-12-17 再監査・T01–T08 最終検証（現行 v2 / rev2）

> **位置づけ:** 本節は 2026-12-17 再監査の現行 revision（IPA single v1 / multi v2、
> FRI AIR `(10,2)` rev2）に対する最終ローカル検証証跡である。§6 は 2026-12-16 の旧
> v1/rev1 履歴であり、本節の PASS に流用しない。すべて開発コンテナ内 Ubuntu x86_64 で
> 実行したローカル結果であり、**experimental / 未監査 / production-blocked** を維持する。
> GitHub Actions、macOS arm64 / 他アーキ実機、Browser/JS/Node/Web Crypto/ICP/mobile
> runtime、外部実環境 consumer・第三者資産移行、外部監査・第三者 KAT・本番承認、公開
> release/tag/asset upload は未実施・対象外で PASS としない。

### 7.1 環境・ツールチェーン・基準・証跡

- 作業ツリー: `/application`、base commit
  `2b7bdb8fd91edc1b82c7deabfe0952dc218fe6ff` + dirty 未コミット変更（AGENTS.md により
  `git add` / `git commit` は未実行）。クリーン commit の証跡とは主張しない。
- コンテナ: Ubuntu x86_64（Linux native）。固定 toolchain（`ci/toolchain.env` 正本）:
  Rust `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / Cargo `cargo 1.99.1 (5f94df478 2026-08-27)`、
  Nim `2.2.12 [Linux: amd64]`、WASI SDK `35.0+m`（LLVM/clang `23.1.6-wasi-sdk`、
  `/tmp/opencode/wasi-sdk`）、Wasmer `7.6.0`
  （`/tmp/opencode/wasmer-extract/bin/wasmer`）。
- 検証ログ（未コミット・一時領域）: `/tmp/opencode/t08-g1`（Tier-1：`01-test_halo2_kzg_migration.log`、
  `02-test_halo2_kzg_migration_fri.log` / `.retry1.log` / `.retry2.log`、`03-...legacy.log`、
  `04-test_bn254_legacy_optin.log`、`05-test_migration_priority.log`）、
  `/tmp/opencode/t08-g2`（Tier-2 各 log / status / `lock-sha256.txt`）、
  `/tmp/opencode/t08-legacy`（補助 legacy / `05-nimble-testHalo2KzgMigration.log`）。
  ログはリポジトリへコミットしない。
- lock / 依存: `rustcrypto-ffi/Cargo.toml`・`rustcrypto-ffi/Cargo.lock`・
  `examples/*/Cargo.toml`・`examples/*/Cargo.lock` の working-tree 差分は空。
  `rustcrypto-ffi/Cargo.lock` SHA-256 は
  `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`（不変）。
  `examples/halo2-kzg-migration/Cargo.lock` は
  `ee11432b058040a602d2e152c4759ab63b436356f808eccf2f7c2eddf15368eb`、
  `examples/plonky3-external-air/Cargo.lock` は
  `340acda92684921067aa055efe634c78a3e3c83a6883fa4c22c140f5f7354ff1`。
  新規依存・新規ライセンスなし（既存 `zakura-halo2-*` 4.0.0 / `p3-*` 0.8.0 pin のみ）。

### 7.2 現行 revision・新共通 statement・digest / pin / fixtures

- 新共通 multi statement（IPA `0x2_1002` version 2 と FRI AIR `(10,2)` revision 2 で共有、
  比較用 synthetic fixture。旧 proof との完全互換や任意 witness 等価性は主張しない）:
  論理 256 rows、public `[a0,a1,b0,b1]`（fixture `[1,2,2,4]`）、witness `s in 0..=65280`
  （fixture `s=1`、境界 `s=0/65280` 正例・`s=65281` 負例）、copy `a[0]=a0,a[1]=a1,
  b[0]=b0,b[1]=b1`、全行 gate `b=2a`、`r=0..254` の transition `a[r+1]=a[r]+1`
  （終端→先頭 wrap なし）、全行 `a[r]` を 16 個の boolean bits と再構成で 16-bit
  unsigned に拘束。`b` は最大 131070 の整数（16-bit ではない）。Pasta / Goldilocks
  modulus は十分大きく mod reduction を含まない。
- IPA:
  - `examples/halo2-kzg-migration/src/multi.rs`: `CIRCUIT_ID = 0x2_1002`、
    `CIRCUIT_VERSION = 2`、`NAME = halo2-kzg-multi-ipa-migration-v2`、`ROWS = 256`、
    `RANGE_BITS = 16`、`MAX_START = 65280`、`CIRCUIT_DIGEST =
    9972b56b2a9939f1b8847483a682450a03b50badd63c8d4f10fe2b01dbca8eb2`
    （固定 `DIGEST_FRAMING` の SHA-256）。single `0x2_1001` は version 1 のまま。
    `rustcrypto-ffi/src/zakura/external.rs` は外部 circuit_version の非ゼロ値を受理し
    version 0 を拒否する最小変更（version 1 / 2 共存）。
  - fixture: `tests/fixtures/halo2_kzg_migration/manifest.json` revision
    `halo2-kzg-migration-pasta-ipa-fixtures-v2`。現行 2 circuits
    `single_v1.*`（proof 1,280 B / instances 68 B、`vk_digest aed476d7...` /
    `params_digest d8f7f29d...` 不変）と `multi_v2.*`（proof 3,008 B / instances 168 B、
    `vk_digest 1f55b797f9fcfcd7ec07c28aae18f1c3801f896ed9f3e7bd3f16171e85c9f3d7`、
    `params_digest a7615f171200a78c26b00f33b7a0a1e44ae9261d83dcaeb50c7d24749daaf64d`、
    proof sha256 `bbea72e9c9c427df464b58ea65d817e245a0e4984846d25c63e3d11586dab2c2`、
    instances sha256 `3ed64e6f984bc3bdc028b02690a982ac3005d9fd7213c047b7fdcc5a976cc076`）。
    historical `history/multi_v1.*` 4 public files（v1 proof 1,920 B 等）を保全し
    version 2 では拒否。manifest は schemaVersion 1、`witness_policy` で witness/PK/
    secret 非保存を明記し、fixture は public-only。
- FRI:
  - `examples/plonky3-external-air/src/halo2_kzg_migration.rs`: AIR id 10 / revision 2
    （application profile `0x5033_0003` / revision 1、Goldilocks、Hiding FRI）。
    256 logical rows、committed_degree_bits 9、width 21、`next_row_columns = [0,3,4]`、
    max constraint degree 2、constraint count bound 64、quotient chunks 4、max proof
    bytes 262,144、public 4 fields 94 B、witness 16 B（canonical LE `advice0_start=s` と
    冗長 `advice1_start=b_start=2s`、consumer/FFI 境界で範囲検査、`b` は gate で束縛）。
    historical rev1 128-row source は `src/halo2_kzg_migration_v1.rs` に退避し未登録。
  - descriptor manifest `RCP3AIR2` は 334 B、canonical descriptor digest
    `614a7cb760bfb3b5c5f579ed7057bf8ddea1864ab8945aaa38c8aadbc0d06eed` を
    consumer pin として独立保持し、source / layout / dependency / context digest、
    profile / AIR identity / schema 順序 / shape / limits を verify 前に検査する。
    `examples/plonky3-external-air/src/ffi.rs` は `(10,2) => Halo2KzgMigration` を
    registry に登録し、既存 7 AIR を維持、`(10,1)` は未登録・拒否、
    `rustcrypto_plonky3_app_max_proof_len` は全 8 登録 descriptor の最大値から導出。
  - fixture: `tests/fixtures/halo2_kzg_migration/fri/manifest.json`（revision
    `halo2-kzg-migration-fri-fixtures-v1`、`current_air_revision = 2`）。
    `fri/v2/{fixture.proof,fixture.public,fixture.descriptor,fixture.descriptor.sha256}` は現行 public-only
    （proof 168,755 B / sha256 `9649f467...`、public 94 B / `1df4d038...`、
    descriptor 334 B / `614a7cb7...`）、historical `fri/v1/*` は rev1 proof 147,179 B /
    descriptor 330 B / digest `26fa3058...`。witness/PK/secret/legacy BN254 bytes は
    保存しない。Nim は `halo2_kzg_migration_fri_fixture.nim` で同一 public bytes を
    Native/WASI に staticRead 埋め込み。

### 7.3 T01–T08 実装・テスト対応（現行）

| Task | 実装・テスト（要点） | 現行検証結果 |
|---|---|---|
| T01a | ADR-0130 共通 relation / revision / digest framing 固定 | 本節・ADR 更新 |
| T01b | IPA `multi.rs` v2、MockProver 制約レベル負例（中間行改変、範囲外、非 boolean、再構成不一致、copy/selector/public 順序、最終行・no-wrap、境界 s=0/1/65280 正例・65281 負例）、`tests/{multi_constraints,multi_descriptor_binding,fixtures,instance_proof_validation,roundtrip,ffi,descriptor_binding,verify_only}.rs` | Rust example **20 passed** / verify-only **14 passed**（0 failed/ignored） |
| T01c | FRI AIR `(10,2)` rev2（256 rows、16-bit boolean+recomposition、progression、copy/gate、b_start 冗長束縛）、historical rev1 退避、`tests/halo2_kzg_migration.rs` | Rust example **14 passed** / verify-only **6 passed**（0 failed） |
| T01d | IPA fixture revision v2（`single_v1` / `multi_v2` / `history/multi_v1`）、FRI `fri/{v1,v2,manifest.json}`、旧 revision 拒否、`build.rs` source digest 波及の既存 example 全回帰 | `ci/test_plonky3_application.sh` PASS 20 / SKIP 1、旧 v1/rev1 cross-revision 拒否テスト PASS |
| T02 | `ffi.rs` `(10,2)` dispatch 登録・`(10,1)` 未登録・max proof len 全 descriptor 導出、`tests/halo2_kzg_migration_ffi.rs`、verify-only export 分離 | raw FFI **8 passed**（verify-only **5 passed**）、既存 registry / AIR 回帰 PASS |
| T03 | Nim typed consumer `nim/halo2_kzg_migration_fri.nim`（inspect / validatePublicValues / validateProof / prove / verify / verifyPinned / expectedPublicValues、独立 descriptor pin）、`tests/algorithm/test_halo2_kzg_migration_fri.nim`（Native/WASI 共通 11 cases）、`tests/inventory/optin-roots.json` 追加、inventory 更新 | Native/WASI 共通 suite 各 **11 cases**、fixture/negative/cross-profile 拒否 PASS |
| T04 | `tests/wasi/halo2_kzg_migration_fri_suite.nim`、`tests/interop/halo2_kzg_migration_fri_interop.nim`（fresh proof を in-memory synthetic witness から独立生成、metadata/公開値/tamper 拒否）、`ci/test_proof_interop.sh --profile halo2-kzg-migration-fri` | Native↔WASI **3 cases × 両方向** PASS（native proof 168,243 B `58cb0641...` / WASI proof 167,635 B `dd0c558e...`、public 94 B `1df4d038...` 両 target 同一） |
| T05 | IPA verify-only prove stubs（status 27・副作用なし）、profile-aware Nim consumer/verify-only suite、FRI verify-only `test_halo2_kzg_migration_fri_verify_only.nim`（9 cases）、compile-negative prove probe、`audit_halo2_kzg_migration_fri_closure.py`、verify-only 3 target archive/final closure | IPA pinned **360** / fresh prover proofs **372** checks×Native/WASI failed 0（prove=stub27）、verify-only archives Native 41,091,470 B `01089f...` / WASI 17,571,774 B `33a0d4...` / Bare 17,451,644 B `c1a2bc66...`（各 10 roots/2 stubs）、final Nim Native 13,513,536 B `49f6bf...` / WASI 3,838,002 B `aba0b8...`（forbidden absent）。FRI verify-only Native/WASI 各 **9 cases**、Native 2 回反復で structured events 一致、WASI wasm 5,191,552 B `526ecadf...` / `random_get` import なし、prove compile-negative diagnostic `attempting to call undeclared routine: 'prove'` / prover exit 0、verify-only app roots 12 vs prover 13、forbidden roots（`rustcrypto_plonky3_app_prove` / `create_proof` / `keygen_pk` / `SecretWitness` / `new_prover_rng` / `prover_rng` / `random_cb` / `prove_entry` / `getrandom`）不在。`StdRng` 型引数名メタデータ残存は verifier 型名のみで entropy/prover 関数不在 |
| T06 | IPA Bare `nim/bare_verifyonly_probe.nim`、schemaVersion 2 local manifest generator / fail-closed resolver、`test_manifest_resolver.py` 20 cases。FRI `nim/halo2_kzg_migration_fri_bare_probe.nim`、生成/解決/監査 script、`ci/wasm/test_halo2_kzg_migration_fri_local.py`、manifest 39 / report 15 cases | IPA local manifest neg **20 cases** PASS、Bare Nim final **1,301,833 B** / sha256 `61abc6be668ac34346947c10ffd5064328450a34d2223e87816f6adda1c6e287` imports 0 / exports 2、required roots 9、final prove stubs 0、forbidden absent、report re-verify PASS（link-only）。archive 17,451,644 B `c1a2bc66...` 10 roots/2 stubs。補助 Rust Bare probe 1,276,884 B `14b82c...` imports 0 / exports 2（link-only）。FRI manifest neg **39** / report neg **15** PASS、Bare final **1,921,876 B** / sha256 `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`、imports 0 / exports 2（`memory`, `nim_probe_halo2_kzg_migration_fri`）、required roots 10、defined 531 / undefined 0 / sections 13、forbidden 不在、gc-sections/strip-debug present、report re-verify PASS（link-only）。prover-enabled Bare は未構築・PASS 主張なし |
| T07 | `ci/bench_halo2_kzg_migration.sh`、`bench.nim`（IPA single v1 / multi v2）、`halo2_kzg_migration_fri_bench.nim`、JSONL schema v2、docs benchmark | 10 records（旧 v1 4 を byte-for-byte 保持 + 新 6）、詳細 §7.4 |
| T08 | opt-in Nimble tasks 3 件（`testHalo2KzgMigration` / `testHalo2KzgMigrationFri` / `benchHalo2KzgMigration`）、Tier-1/Tier-2 全回帰、evidence/ADR/docs 同期、最終差分監査 | §7.5–§7.8、全必須 gate exit 0、未チェック 0、ブロッカー 0 |

### 7.4 T07 共通 statement benchmark（2026-12-17）

- コマンド: `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer HALO2_KZG_BENCH_RUNS=20 HALO2_KZG_BENCH_WARMUP=2 bash ci/bench_halo2_kzg_migration.sh` → exit 0（`runs=20`, `warmup=2`）。
- `docs/engineering/halo2-kzg-migration-benchmark.jsonl` は 10 records（先頭 4 = 旧 IPA v1 履歴を byte-for-byte 保持、追加 6 = 新 revision）。`HALO2_KZG_BENCH_RUNS=19` / `HALO2_KZG_BENCH_WARMUP=1` は exit 1（fail-closed）。
- IPA multi v2: Native prove p50/p95 233.580/265.494 ms、verify 12.544/21.817、verifyPinned 12.673/17.026、invalid 11.080/12.937、proof 3,008 B、prepare cold 383.035 ms。WASI prove 1,179.405/1,460.031 ms、verify 62.360/81.923、verifyPinned 65.483/77.448、invalid 58.333/62.370、proof 3,008 B、prepare cold 1,839.244 ms。Native peak RSS 18,212 KiB、WASI host 161,424 KiB、WASI linear memory 123 pages = 8,060,928 B。
- FRI AIR `(10,2)` rev2: Native prove p50/p95 10,329.503/11,713.828 ms、verify 14.036/16.661、verifyPinned 13.854/17.442、invalid 0.276/0.329、proof 161,395–173,779 B、setup 0.013 ms、Native peak RSS 26,276 KiB。WASI prove 15,879.491/18,959.847 ms、verify 18.794/22.044、verifyPinned 18.883/22.180、invalid 0.272/0.361、proof 163,539–171,539 B、setup 0.009 ms、WASI host RSS 275,424 KiB、linear memory 331 pages = 21,692,416 B。wasm 5,359,634 B / Native binary 7,922,104 B / Native app archive 9,950,140 B + common 27,019,184 B / WASI app 6,651,828 B + common 13,379,786 B。SRS/PK/VK/params artifact 等は transparent/stateless のため `null` + 理由を記録（0 と混同しない）。
- 全 warmup + measured proof を独立 expected public で verify/verifyPinned し、tampered proof 20/20 を拒否。double release 拒否は IPA で確認。
- **warm p95 5 s 設計参考値超過（FRI、非ブロッカー follow-up）**: 原因は既存 typed API の prove 出力 buffer が 4096 B から倍々 grow し、C ABI が `OUTPUT_TOO_SHORT` でも full proof を再計算するため ~165 KiB proof で ~7 回の full proving が走ること（`warm_p95_over_5s_note` / `prove_boundary_note`、benchmark 文書 §4/§7）。制約・blinding・security parameter は弱めておらず、5 s は SLO でも本番保証でもない。API/バッファ最適化は follow-up として ADR-0130 / 本節 / benchmark 文書に記録し、非ブロッカーとする。

### 7.5 T08b Tier-1 必須 gate（実行コマンド・結果）

すべて Ubuntu x86_64 コンテナ、固定 toolchain、base `2b7bdb8` + dirty tree。
`WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer` を付与。

1. `bash ci/test_halo2_kzg_migration.sh`（fresh）→ **exit 0**
   - fixture manifest 検証: 現行 2 circuits（single v1 / multi v2）+ historical 4 files、public-only / witness・PK・旧 `RCH2*` なし。
   - Rust 20 passed / verify-only 14 passed。
   - Native/WASI emit **各 356 checks** / cross verify **各 354 checks** failed 0、両方向 interop PASS。
   - verify-only archives Native 41,091,470 B `01089f...` / WASI 17,571,774 B `33a0d4...` / Bare 17,451,644 B `c1a2bc66a1354751b3e42ea52656d18a0ad4e038ebcb820b97972a0ce9df92e7`（各 10 roots / prove stubs 2、forbidden absent）、final Nim artifacts Native 13,513,536 B `49f6bf...` / WASI 3,838,002 B `aba0b8...`、pinned 360 / fresh prover proofs 372 checks each failed 0（prove=stub27）。
   - VK prepare / verify / verifyPinned / release / stale / double-release を実行確認、local manifest negative 20 PASS。
   - Bare Nim final link **1,301,833 B** `61abc6be668ac34346947c10ffd5064328450a34d2223e87816f6adda1c6e287`、imports 0 / exports 2、required roots 9、final prove stubs 0、forbidden absent、`verify_report.py` re-verify PASS（**link-only、実行しない**）。補助 Rust Bare probe 1,276,884 B `14b82c...` imports 0 / exports 2（link-only）。
2. `bash ci/test_halo2_kzg_migration_fri.sh`（fresh retry2）→ **exit 0**
   - **透明な実行注記:** 初回および retry1 は、並行実行中の G2 Plonky3 gate が共有 `rustcrypto-ffi/dist` を再ビルドしたことによる競合で失敗した。隔離 `ci/test_wasi.sh` は PASS し、G2 完了後に fresh retry2 で full PASS した（コード不具合ではない。ログ `02-...log` / `.retry1.log` / `.retry2.log`）。
   - prover shared suite Native **11 cases** / WASI **11 cases**（wasmer_exit=0、wasm 6,482,034 B）、Native→WASI / WASI→Native interop **3 cases ずつ両方向** PASS。
   - verify-only Native **9 cases** ×2 回反復で structured events/summary 完全一致、WASI **9 cases** wasmer_exit=0（wasm 5,191,552 B sha256 `526ecadf22e32ea058590cc0e3c35f10f6e7a35b02e6c752bca836260e1eb946`）。
   - compile-negative: verify-only で prove probe は非ゼロ＋診断 `attempting to call undeclared routine: 'prove'`、prover profile は exit 0。
   - feature/manifest/closure 3 targets PASS: verify-only app roots 12 / prover 13、verify-only manifest/archive は prover と別 hash。final Native verify-only artifact 8,154,352 B `355e6ef2...`、WASI verify-only artifact 5,191,552 B `526ecadf...`、forbidden roots 不在、WASI `random_get` import なし。FRI archive: Native app 5,895,498 B `cff5bdeb...` + common 26,243,916 B `e3cca0c3...` / WASI app 3,825,914 B `de19516a...` + common 13,045,532 B `733a6a1b...` / Bare app 3,900,482 B `ba95f607...` + common 11,724,706 B `ffa876f2...`。
   - local manifest negative **39 cases** PASS + report negative **15 cases** PASS。
   - Bare final wasm **1,921,876 B** sha256 `7b54fcaf81c411bac454891d459bcb08d66cc611117bb26516e536efe6741061`、imports 0 / exports 2（`memory` + `nim_probe_halo2_kzg_migration_fri`）、required roots 10、defined 531 / undefined 0 / sections 13、forbidden/getrandom/random_cb absent、gc-sections/strip-debug present、re-verify PASS（**link-only、実行しない**）。
3. `bash ci/test_halo2_kzg_migration_legacy.sh` → **exit 0**
   - `lib_halo2` 117 / `halo2_multi_fixture` 1 / `halo2_robustness` 12 / `halo2_kzg_migration` 3 passed（合計 133）、0 failed / 0 ignored。
4. `bash ci/test_bn254_legacy_optin.sh` → **exit 0**
   - legacy bundle 34 archives / 159 roots + tarball + Nim legacy consumer + `test_bn254`、field-only 28 archives / 135 roots + tarball + Nim consumer、field-only に DB254 roots なし。
5. `bash ci/test_migration_priority.sh` → **exit 0**
   - feature/manifest/cargo tree closure（native + wasm32 2 target ×2）、compile checks、BN254 allowlist 17 files PASS（既存 review note: marker なし 2 files は pre-existing）、`archives.json` optional 9、Nim guards / direct import 負例、standard **25 archives / 129 roots** no BN254、fresh consumer / tarball、legacy / field-only opt-in gate。
   - 任意 profile KAT suite（`RUN_PROFILE_TESTS=1` 要）は未設定のため SKIP。macOS-arm64 / ICP host は対象外・静的のみ。

### 7.6 T08b Tier-2・raw security / codec / fuzz / entropy・補助 legacy / Nimble

- `bash ci/test_plonky3_application.sh /tmp/...` → **exit 0**、report PASS 20 / SKIP 1（`external-git-consumer` は公開 SHA / network 必須。fresh local consumer は実行）。Rust lib 60、PRF 13、KAT 10、external AIR prover / verify-only 全 test（T01/T02、verify-only は exporter gate 修正後 PASS）、Nim app 26 / typed 13 / air_prf_smoke 3 / provider 9 / coexistence 3 / verify-only 2、framework boundary、bundles、fresh consumer、tamper、fresh AIR consumer。
- `bash ci/test_plonky3_app_wasi.sh` → **exit 0**（26/13/9/3/2/3 tests failures 0、wasm sizes 4,568,147 / 5,715,646 / 2,697,455 / 3,217,643 / 4,378,880 / 5,656,561、prepared identity prover/verify-only strict PASS）。
- `bash ci/test_zakura_identity.sh` → **exit 0**（cubic/range-u64 emit→別プロセス verify、public artifacts 10 files、witness/secret 0）。
- `bash ci/test_zakura_verifyonly.sh` → **exit 0**（Rust verify-only 1、manifest 33 roots/archive 42,300 B/34 symbols/prover internal 0、Native Nim verify-only 9 cases、Bare 1,819,567 B `73d12fe55feaba7fa8fd3dd82da6109debf5d33b406b765f4a80d664a3c94919` imports 0 exports memory+nim_probe_zakura_verify_only required 19、external verify-only 12 circuits/60 files/608,216 B/proof 30,528 B Native+WASI checks=63 profiles=3 prove=stub27、Bare link-only incl 0x20003/0x20004）。`bash ci/test_zakura_verifyonly_wasm.sh` → **exit 0**（同 probe size/sha imports 0 report OK 19 symbols）。
- `RUSTCRYPTO_ARCHIVE_SPLIT_REBUILD=1 bash ci/test_archive_split.sh` → **exit 0**（linux-x86_64 / wasm32-unknown-unknown / wasm32-wasip1 各 25 archives / 24 algorithms / 129 roots no BN254、3 Nim consumers compile/run/nm PASS）。
- `bash ci/test_release_consumer.sh` → **exit 0**（3 target standard 25 archives / 129 roots、dist sizes linux 30,888,499 B manifest sha `e3cf2835...` / wasm32-unknown-unknown 15,631,497 B `b68afcd2...` / wasm32-wasip1 15,719,528 B `da258e31...`、isolated Nimble install 1、3 target resolver、consumer stdout `verification: true`、`--passL` なし、legacy BN254 link rejected）。
- `RUSTCRYPTO_STAGE_REAL_TARGETS="linux-x86_64 wasm32-unknown-unknown wasm32-wasip1" RUSTCRYPTO_STAGE_REQUIRE_REAL=1 RUSTCRYPTO_STAGE_POLICY=standard bash ci/test_release_archive_staging.sh` → **exit 0** PASS 20 cases（synthetic 18 + real-bundle-smoke + invalid-arguments）、real staging 3 targets policy=standard result=staged。`bash ci/test_zakura_release_tarball.sh` → **exit 0** tarball listing/checksum OK（standard dist 復元）。
- raw FFI / codec / fuzz / entropy:
  - `bash ci/test_halo2_ipa_codec_robustness.sh` → **exit 0**（full,bn254-legacy 14 passed / +halo2-ipa-verify-only 11 passed）。
  - `bash ci/test_zakura_entropy_fault.sh` → **exit 0**（Native/WASI entropy 3/3 + verify-only 3/3 failed 0、product archive symbol separation test-only hook 0）。
  - `ci/test_zakura.sh` の直接 integration targets: application 1 / codec_props 7 / ffi_hardening 6 / poseidon_kat 6 / range_lookup 12、verify-only codec_props 7 / ffi_hardening 6（ignored 1 は明示 benchmark で gate 外）。
  - `bash ci/test_groth16_bls12381_fuzz.sh` → **exit 0**（debug deterministic corpus 7 passed）。
  - coverage mapping: raw FFI=`zakura_ffi_hardening`、property/codec fuzz=`zakura_codec_props`、codec mutation/DoS/panic=`halo2_ipa_codec_robustness`、deterministic fuzz=`groth16_bls12381_fuzz`、entropy fail-closed=`test_zakura_entropy_fault`。必須カバレッジの払い出しなし。
- lock / deps / license 監査: `rustcrypto-ffi/Cargo.toml`、`Cargo.lock`、`examples/*/Cargo.{toml,lock}` 差分空、`rustcrypto-ffi/Cargo.lock` SHA-256 `ce5294...` 不変。新規依存は既存 pin の利用のみ。リポジトリに license/SBOM 生成 script はなく、docs に既存の SBOM NOT MEASURED / 未生成 gap を明記（新規回帰・新規依存・新規ライセンスなし）。
- 補助 legacy / Nimble:
  - `RUSTCRYPTO_TEST_PROFILE=legacy bash ci/test_native.sh` → **exit 0**（Native delta 114 cases PASS、inventory PASS、fresh 34/159 bundle）。
  - `bash ci/test_halo2_wasm.sh --native-only /tmp/...` → **exit 0**（Native smoke `halo2 kzg bn254 fixture smoke: ok` + legacy gate 117/1/12/3、wasm build は意図的に skip し S2/S3 R10.4 でカバー）。
  - legacy WASI `bash ci/test_wasi.sh --source tests/wasi/bn254_legacy_suite.nim --features full,bn254-legacy --profile-label legacy --policy legacy --nim-define rustcryptoBn254Legacy` → **exit 0**（WASI 110 cases PASS / failures 0 / wasmer_exit=0 / inventory PASS、fresh 34/159、wasm 11,499,117 B `0f49b0133075bbae8ed691ce633199acc9d28c293077e08efa32e20319ca0b2a`、imports WASI preview1 のみ）。
  - legacy Bare: `ci/build_test_archives.sh --target wasm32-unknown-unknown --features full,bn254-legacy --profile-label legacy --policy legacy`（34 archives/159 roots）→ `ci/build_wasm.sh --profile legacy ...` → `verify_report.py` exit 0。final wasm 961,304 B sha256 `a29261351bdb7cab2b0f7cb6d579c0b96c3f5a45c7642eb6dd3ebd7a12e89b32`、imports 0 / exports `memory` + `nim_probe_bn254_legacy`、required 5 symbols present、linked archives に bn254 / bn254_field / groth16 / halo2_ipa / halo2_kzg / common、forbidden hits 0、defined 609 / undefined 0 / sections 13、link-only。
  - `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer nimble testHalo2KzgMigration` → **exit 0**（IPA migration gate PASS: 20/14、356/354、360/372、Bare 1,301,833 B、legacy gate 117/1/12/3）。

### 7.7 最終 source / diff / security / constraint / fixture 監査

- コアソース変更は `rustcrypto-ffi/src/zakura/external.rs` の外部 circuit_version
  非ゼロ受理・version 0 拒否のみ。`rustcrypto-ffi/Cargo.toml` / `Cargo.lock` と
  examples の `Cargo.toml` / `Cargo.lock` に差分なし（lock SHA-256 不変）。
- 新規 JS/TS テスト基盤（Node.js / npm / npx / Playwright / Chromium / Node WASI /
  wasm-bindgen CLI / JS PocketIC）の追加・再導入なし。既存の Browser/JS/ICP は
  historical/superseded のまま。
- witness / PK / secret は fixture・manifest・ログ・差分にコミットしない。IPA fixture は
  現行 8 public files + historical 4 public files、FRI fixture は `fri/v1/*`・`fri/v2/*`・
  `manifest.json` の public-only；manifest の `witness_policy` に非保存を明記。
- 制約・blinding・security parameter（Hiding FRI、Pasta IPA、16-bit range constraint 等）は
  弱めていない。旧 proof/VK/params/instances の新 profile 受理・旧 legacy verifier による
  新 proof 受理なし。data-only VK import 非対応・BLS12-381 KZG NOT ADOPTED・BN254
  rollback 禁止を維持。新 KZG / 曲線 crate なし。
- 標準 bundle は 25 archives / 129 roots で BN254 archive なしを維持。legacy opt-in /
  field-only の隔離を維持。example-local manifest / archive は core `archives.json`・
  標準 manifest・vendor tree に登録されない。
- fixture 内に witness/PK 実体なし。fixture manifest は schemaVersion 1、example-local
  generated manifest は schemaVersion 2（archive size / sha256 / target / profile /
  ownership / linkOrder を検証）。

### 7.8 残制限・未実行 / Gate 再判定

- **Gate B / C / D を 2026-12-17 にローカル完了と再判定**（Gate A 確立済み、T01–T08 全
  subtask 完了、適用する必須ローカルテスト全成功、未検証/ブロッカー 0）。判定はローカル
  設計・検証のみであり、外部監査・本番承認・公開 release・第三者検証を含まない。
- 未実行 / 対象外（PASS としない）: GitHub Actions 実行、macOS arm64 / 他アーキ実機、
  Browser/JS/Node/Web Crypto/ICP/mobile runtime 実行、外部実環境 consumer・第三者資産
  移行、外部監査・第三者 KAT・本番承認、公開 release/tag/asset upload、Bare Wasm の
  実行（仕様上 link-only）。`ci/test_migration_priority.sh` の任意 preferred-profile KAT
  suite は `RUN_PROFILE_TESTS` 未設定で SKIP、`ci/test_plonky3_application.sh` の
  `external-git-consumer` は公開 SHA/network 必須で SKIP（fresh local consumer は実行）。
- 残課題は非ブロッカーの最適化 follow-up のみ: FRI warm prove p95 の 5 s 参考値超過は
  既存 typed API の出力 buffer 成長と `OUTPUT_TOO_SHORT` 再計算による（§7.4）。制約・
  blinding・security を弱めず、ADR-0130 / benchmark 文書 / 本節に記録する。
- experimental / 未監査 / production-blocked を維持し、外部検証・本番承認・公開 release を
  PASS としない。
