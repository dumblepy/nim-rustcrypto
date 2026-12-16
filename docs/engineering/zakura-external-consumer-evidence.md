# Zakura external circuit consumer evidence（T06c）

- 対象: `examples/zakura-external-circuit` の compile-time external circuits
  - `0x2_0002` `two-path-u128`（version 1、k=14..=15、witness 2256 B、public 4）
  - `0x2_0003` `two-path-u128-prf`（version 1、k=14..=15、witness 2320 B、public 6）
  - `0x2_0004` `prf`（version 1、k=8、witness 96 B、public 1）
- 関連: `docs/zakura.md`、branch rule 122 の T06c、`ci/test_zakura_external_nim.sh`、
  `examples/zakura-external-circuit/nim/`、`tests/fixtures/zakura/external/`
- 実行日 / 環境: 2026-12-16、Ubuntu Linux x86_64 コンテナ
  - Rust/Cargo `1.99.1` (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`)
  - Nim `2.2.12`
  - WASI SDK `35.0+m` / clang `23.1.6-wasi-sdk` / LLVM `23.1.6`
  - Wasmer `7.6.0`
  - host clang `21.1.8`、host LLVM `21.1.8`、host wasm linker `23.1.1`

> **位置づけ:** 外部回路 consumer のローカル開発検証証跡である。example の
> 合成テスト vector を用いた smoke/contract 検証であり、第三者監査、
> production ready、性能保証、実資産利用の承認ではない。`experimental` を維持する。

## 1. 実装と ABI 境界

- `examples/zakura-external-circuit/src/ffi.rs` に
  `TwoPathU128Circuit` 用の C ABI roots を追加した。
  - `zakura_external_two_path_u128_{prepare,prove,verify,verify_pinned,instances}`
  - 既存の `zakura_external_prf_*`（`0x2_0003`）と
    `zakura_external_prf_unit_*`（`0x2_0004`）の名前は変更しない。
  - 3 回路はすべて compile-time `ApprovedCircuit` であり、built-in ID として
    登録・偽装しない。handle は compile-time profile に束縛され、別回路の root に
    渡すと `RUSTCRYPTO_ERR_VERSION_MISMATCH` (32) で拒否される。
- `examples/zakura-external-circuit/nim/` にローカル Nim consumer を追加・拡張した。
  - `zakura_external_two_path_u128.nim`: `0x2_0002` の raw/type-first binding
  - `zakura_external_prf.nim` / `zakura_external_prf_unit.nim`: 既存 binding を維持し
    params digest 取得を追加
  - `external_consumer.nim`: Native/WASI 共通の同一 suite・fixture・assertion
  - `resolve_external_manifest.py` / `zakura_external_prf_manifest.json`:
    compile-time target ごとに方式別 consumer staticlib を選択
    - Native: `target/release/libzakura_external_circuit.a` + system flags
    - WASI: `target/wasm32-wasip1/release/libzakura_external_circuit.a`
  - Rust `staticlib` は core を含む自己完結 archive なので、core archive を
    二重リンクしない。core `manifest.json` / `src/rustcrypto` は変更しない。
- `examples/zakura-external-circuit/examples/export_external_circuit_fixtures.rs`:
  3 回路の公開 fixture（proof / instances / vk_digest / params_digest）を生成し、
  実 prover/verifier で検証する example。witness はメモリ上だけで構築し、
  ファイル・標準出力へ書かない。

## 2. Public fixtures と独立 pin

Check-in 先: `tests/fixtures/zakura/external/`
- manifest revision: `zakura-external-consumer-fixtures-v1`
- manifest SHA-256:
  `ea776f2f73259c025e840513512fe0eed1d10b0e87de10c916a4d267a0feddf8`
- fixture は proof / instances / vk_digest / params_digest の 12 ファイルのみで、
  witness / secret は一切含まない。
- witness は Nim consumer が小さな公開合成テスト定数からメモリ上で決定論的に
  構築する（`0x2_0003` の PRF 出力は公開 instance として fixture から取得し、
  秘密鍵等はソース内の合成テスト値のみ）。

生成コマンド（`examples/zakura-external-circuit` で実行）:

```sh
cargo run --locked --release --example export_external_circuit_fixtures -- <out-dir>
```

独立 pin は `ci/test_zakura_external_nim.sh` に固定値として持つ:
- circuit id/version、k range、fixture k、witness length、instance columns、
  public values、app-owned `circuit_digest`
- 下記の `vk_digest` / `params_digest` 値
- 各 fixture file の byte 数と SHA-256
- manifest が参照するファイル集合（witness 名や余分なファイルを拒否）

| profile | id | k | proof bytes / SHA-256 | instances bytes / SHA-256 |
|---|---|---|---|---|
| two-path-u128 | `0x2_0002` | 14 | 7232 / `444d01f16f74078d4ecfe753162ff20ef16ac43bf8aa2cd757463db40e2ae890` | 164 / `75e8b3c084c833182a118ad6e8460f4487819e604ae81687a1a1cf32f2ff05e4` |
| two-path-u128-prf | `0x2_0003` | 14 | 7744 / `cddcaea5036cbde4315e9ab4e3448478e5abe2c8585b54e14cc54c8f9ecaf700` | 228 / `f16275a2f8ad470a46460a134ca90c0a05dea043068be869672e6aa2d600cb07` |
| prf | `0x2_0004` | 8 | 2848 / `eb663e40e9660a9cca1e201ffa65b3ebb03cc9444452524dd2a2863e21056348` | 68 / `26fa55d40609e45182e4515806c1c9ccf2f9d03325a6e6b2820157e1a76ebf0a` |

| profile | k | `vk_digest` | `params_digest` | `params_digest` file SHA-256 |
|---|---|---|---|---|
| two-path-u128 | 14 | `3596320486bdb9082f905a76c882497823de3a11f6d04666de2b80b8de3cce69` | `252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5` | `930a53ac751657487dfa3e7a324b35a36a6698b30ea6421b163e1688f921927b` |
| two-path-u128-prf | 14 | `d121f1e7825509903a0ec18ee030795e956c7e9d74c80e73fa44290d79dafcb8` | `252d5beb2333297f0c504c7e695a4f1f65d838515d4a08a5902c7581653952f5` | `930a53ac751657487dfa3e7a324b35a36a6698b30ea6421b163e1688f921927b` |
| prf | 8 | `af136621eddf0aa319b612165c5c86454da3246072c4f97a4fedc49faf69585b` | `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64` | `aa54a6a7fd5046c49286da11760cd6232c180e0b112d5ebd3a61691770cbf315` |

- `0x2_0002` と `0x2_0003` の params digest が同一なのは、params artifact が
  circuit ではなく `k` にのみ依存するため。vk digest は descriptor/circuit ごとに異なる。
- fixture 再生成時、gate は instances / vk_digest / params_digest の byte 一致と
  proof 長を確認する。proof byte 列の同一性は要求しない（branch rule の
  「乱数使用時は proof byte 同一性を要求しない」に従う）。生成 example は
  各 proof を実 verifier で検証してから書き出す。
- proof fixture は Rust Native で生成した公開 proof を、Native/WASI の Nim
  consumer 双方が独立に検証する。

## 3. 検証コマンド

```sh
cd /application
bash -n ci/test_zakura_external_nim.sh
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
bash ci/test_zakura_external_nim.sh
```

追加で既存 example FFI 回帰を実行:

```sh
cd /application/examples/zakura-external-circuit
cargo test --locked --release --test ffi
```

`ci/test_zakura_external_nim.sh` は fail-closed で以下を実施する:
1. pinned toolchain（Nim / Rust / WASI SDK / Wasmer）検証
2. Native と wasm32-wasip1 の consumer staticlib build
3. 両 target の C ABI roots 完全一致（3 profile × 5 roots = 15）確認
4. manifest resolver が target 別 archive を選択することの確認
5. core archive bundle（Native/WASI 両方）に `zakura_external_*` が
   含まれないことの確認（core isolation）
6. 独立 pin された checked-in public fixture manifest の SHA-256 / shape 検証
7. Rust export example による fixture 再生成（shape/digest 一致、witness 非出力）
8. Native Nim consumer の compile/run（fixture 正負、prove/verify/pinned、
   handle isolation、double release、Native proof 出力）
9. 同一 Nim source を wasm32-wasip1 に compile/link し、WASI SDK clang/sysroot、
   `--mm:arc --threads:off --exceptions:goto -d:useMalloc -d:noSignalHandler
   --noMain` + `wasi_main.c` shim で `.wasm` 生成
10. Wasmer による import 解決（`wasi_snapshot_preview1` のみ）、`_start` export、
    `undefined_weak` 禁止、15 roots の定義確認
11. Wasmer 7.6.0 上で同一 Nim suite を実行（fixture 正負、prove/verify/pinned）
12. Native Nim 出力 proof を WASI が検証、WASI Nim 出力 proof を Native が検証
    （Native↔WASI 双方向、proof/instances 交換のみで witness は交換しない）

## 4. 実行結果

### 4.1 `ci/test_zakura_external_nim.sh`

実行結果: **PASS**（exit 0）

- toolchain 検証: PASS
- checked-in fixture manifest 検証: PASS（3 circuits / 12 public fixture files）
- Native / wasm32-wasip1 consumer staticlib build: PASS
- consumer C ABI roots: 両 target で 15 roots（3 profile × 5）完全一致、
  既存 `zakura_external_prf_*` / `zakura_external_prf_unit_*` 維持
- manifest resolver target 選択: PASS（Native / wasm32-wasip1）
- core archive isolation: PASS（Native / WASI 両 vendor bundle に
  `zakura_external_*` なし）
- fixture 再生成: PASS（instances / vk_digest / params_digest の SHA-256 一致、
  proof 長一致、witness 非出力）
- Native Nim consumer: **56 checks / 0 failed**
  - `0x2_0002 fixture=pass prove=pass`
  - `0x2_0003 fixture=pass prove=pass`
  - `0x2_0004 fixture=pass prove=pass`
  - `NIM_EXTERNAL_CONSUMER=PASS`
- WASI Nim consumer（同一 source、wasm32-wasip1 / Wasmer 7.6.0）:
  **59 checks / 0 failed**
  - import module は `wasi_snapshot_preview1` のみ、`_start` export あり、
    `undefined_weak` なし、15 roots すべて定義
  - `0x2_0002 fixture=pass prove=pass`
  - `0x2_0003 fixture=pass prove=pass`
  - `0x2_0004 fixture=pass prove=pass`
  - Native Nim が出力した 3 proof を `--verify-dir`（WASI preopen 経由）で
    verifyPinned PASS（Native→WASI。checks が Native より 3 多いのはこのため）
  - `NIM_EXTERNAL_CONSUMER=PASS`
- Native による WASI 出力 proof の逆方向検証: **50 checks / 0 failed**
  - WASI が出力した 3 proof を Native が verifyPinned PASS（WASI→Native）
  - `prove=skipped`（prove 関連 9 checks を除く）
  - `NIM_EXTERNAL_CONSUMER=PASS`
- 最終行: `Zakura external Nim consumer gate passed (Native <-> WASI)`

両 target で実行した主な assertion:
- fixture proof / instances の正例 verify と verifyPinned
- 独立 pin（`vk_digest`、`params_digest`、circuit shape、instance encoding）
- deterministic synthetic witness からの prepare → prove → verify / verifyPinned
  （Native と WASI の双方で 3 profile すべて）
- wrong public instance、tampered proof、truncated instances、wrong pin digest、
  wrong pin length、wrong k の拒否
- 別 external profile の handle を渡した場合の
  `RUSTCRYPTO_ERR_VERSION_MISMATCH` (32) 拒否
- handle 二重 release 拒否
- 埋め込み public fixture を用いた Native↔WASI 双方向 proof 検証

### 4.2 既存 example FFI test

```sh
cd /application/examples/zakura-external-circuit
cargo test --locked --release --test ffi
```

結果: **PASS**（5 passed / 0 failed、`finished in 15.35s`）。既存の
`zakura_external_prf_*` / `zakura_external_prf_unit_*` C ABI 回帰と profile pin が
今回の root 追加後も維持されることを確認した。

## 5. 限界・未実施・フォローアップ

- 外部回路 example は experimental / not audited であり、合成テスト vector の
  検証を production 安全性・性能・第三者 KAT と混同しない。
- handle（prepared keys）は process-local であり、VK/PK の永続 artifact は
  upstream が提供しないため交換しない。交換するのは proof / instances /
  digest pin のみ。
- JS/Node/Browser/ICP runtime は本 gate に含めない。Bare Wasm / ICP の
  既存 build 契約は別 gate の責務を維持する。
- WASI は single-thread 実行であり、性能計測（T08/T09）の証跡ではない。
- 履歴注記: T06 時点の記録では `ci/test_zakura_external_runtime.sh` が旧 10 roots の
  完全一致を検査しており、example README に旧「Nim 未対応」表記が残っていた。T13–T20
  追補後は `ci/test_zakura_external_runtime.sh` が **15 roots**（3 profile × 5 roots）を
  検査し、`examples/zakura-external-circuit/README.md` は Native/WASI Nim consumer・
  verify-only consumer・15 roots を現行として記載する（S03 の旧「Nim 未対応」表は
  historical/superseded と明示）。詳細は本節末尾の「T16c / T20 追補」を参照する。

## 6. T16c / T20 追補（2026-12-16、現行）

T06c の記録は基準時点の履歴として保持し、external consumer の現行検証は以下を追加する。

- **prover consumer（T06c + T13）**: 3 profile（`0x2_0002` / `0x2_0003` / `0x2_0004`）を
  Native/WASI 同一 Nim source で実行し、15 C ABI roots 完全一致、fixture 独立 pin、
  core archive isolation、Native↔WASI 双方向 proof 検証を確認済み（Native 56 / WASI 59 /
  Native reverse 50 checks、failed 0）。`ci/test_zakura.sh` は external crate 全 target を
  `ci/parse_zakura_external_log.py` で検査し、`descriptor_binding` を含む 9 required targets
  （`external_circuit` / `ffi` / `prf` / `prf_independent_kat` / `prf_real` /
  `two_path_u128` / `two_path_u128_prf` / `two_path_u128_prf_matrix` / `descriptor_binding`）を
  要求する。parser 自体の回帰21 tests、`descriptor_binding` 3 passed。
- **verify-only consumer（T16c）**: `examples/zakura-external-circuit/nim/verifyonly_consumer.nim`
  と `zakura_external_verifyonly_manifest.json`、`bare/verifyonly_probe.rs`、
  `ci/test_zakura_external_verifyonly.sh` を追加。compile-time define
  `-d:zakuraExternalVerifyOnly` で example-local link を切り替え、既存 prover manifest /
  resolver 既定動作は変更しない。同一 Nim source を Native と wasm32-wasip1 で実行し、
  3 profile の fixture 正負（verify/verifyPinned、VK/params digest pin、instances encode、
  wrong public/tamper/truncated/indices、pin mismatch/length、wrong k、wrong-profile
  handle status 32、prove stub status 27 で output/out_len 不変、stale handle status 15、
  double release）を **Native 63 checks / WASI 63 checks、failed=0、exit 0** で確認。
  k=14 の bounded timeout は既定 600 s（`ZAKURA_EXTERNAL_VERIFYONLY_TIMEOUT`、300 s 未満・
  非正整数拒否、`timeout --signal=TERM --kill-after=15`、実測 Native 4 s / WASI 89 s）。
- **verify-only root / archive 契約**: prover 契約 15 literal roots と verify-only の
  実測 expected set 15 roots（`_prove` 3 roots は UNSUPPORTED_PROFILE 27 を返す ABI stub）を
  別契約として保持。consumer は raw prove で status 27 と出力/長さ不変を確認する。
  core verify-only bundle 3 target に `zakura_external_*` root なし、および
  `create_proof` / `keygen_pk` / `SecretWitness` / `new_prover_rng` / `prover_rng` なしを
  nm/llvm-nm で確認。upstream VK keygen helper（`keygen_vk` / `SynthesisBackend` /
  `WitnessCollection` / `AdviceWitness`）は verifier prepare 用に許容し、実測出現数を記録する。
- **Bare Wasm（S3 link-only、実行しない）**: external 3 profile の verify-only
  staticlib（wasm32-unknown-unknown）と `bare/verifyonly_probe.rs` を rust-lld で final link。
  12 non-prove external roots と `rustcrypto_zakura_release` を保持し、未参照 prove stub は
  GC されることを確認。既存 `examples/zakura-external-circuit-ic-verifier{,-prf}/canister.rs`
  も同じ staticlib で link-only し、import allowlist（ic0 5 imports）と exports を確認する
  （PocketIC/ICP 実行なし）。Bare は実行 PASS ではない。
- **同期した文書**: `examples/zakura-external-circuit/README.md` は S03 の旧「Nim 未対応」を
  historical/superseded と明示し、現行 15 roots / Native/WASI prover・verify-only consumer /
  Bare link-only / k=14 heavy opt-in（ADR-0129）を記載する。第三者監査・第三者 KAT・
  production 承認は引き続き未実施であり、`experimental` を維持する。
