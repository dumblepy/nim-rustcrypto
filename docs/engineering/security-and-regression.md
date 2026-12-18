# セキュリティレビュー・非回帰監査

> **0.4.0 breaking cutover（#129、2026-12-18）追記 — Historical / superseded:**
> 本書は #124 時点の security/regression 記録 である。本文中の BN254 `bn254-legacy` / `bn254-field-only`、
> `rustcryptoBn254Legacy` / `rustcryptoBn254FieldOnly`、旧 modules / C ABI / archives /
> fixtures / test counts、"BN254 legacy remains" 等の記述は、0.4.0 で退役 backend が
> 完全削除されたため現行仕様ではない。現行契約・実行結果は
> [bn254-stage-d-inventory.md](bn254-stage-d-inventory.md) /
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と
> [v0.4.0 release notes](../releases/v0.4.0.md) を参照する。

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Halo2 IPA / Poseidon2 / Range Lookup / verify-only の内部レビューと
非回帰監査の要約。**外部監査ではない**。数値の詳細は
[`halo2-ipa-performance.md`](halo2-ipa-performance.md) と
[`ic-performance.md`](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/ic-performance.md) を参照。

## 1. セキュリティ上の結論

- Trusted Setup は不要。Params は `k` と vendored `halo2-axiom` の
  決定的 hash-to-curve から導出し、SRS ceremony・秘密 trapdoor・
  caller 提供 generator を使わない。
- 公開 Params artifact は **ビルド入力の生成物**。承認済み payload SHA-256 を
  Rust 定数に固定し、生成時に照合する。artifact をコミットしない。
- `halo2-ipa-params-artifact-required` は未承認 `k` で
  `ParamsIPA::new(k)` を起動せず fail-closed する。
- prepared-VK cache は complete VK envelope SHA-256 + circuit scope +
  circuit_id + k をキーにし、**検証成功後だけ**挿入する。
  envelope の構造検証と digest pin は毎回実施する。
- VK digest pin は引き続き必須。構造検証（magic / circuit id / 内部 VK）だけでは
  未承認 VK と承認済み VK を区別できず、同じ envelope 形式のまま VK を差し替える
  ことはできる。認可境界は独立に配布した承認済み VK の SHA-256 digest である。
- Poseidon2 の全 round、IV、padding、未使用 rate/capacity lane、
  copy constraint、digest、秘密入力 binding は維持している。
- Range Lookup は固定 table、`complex_selector`、入力 Cell への copy
  constraint を使い、witness で selector/table を変更できない。
  悪意 digit、再構成改変、selector 省略、table 0 欠落を負例で拒否した。
- IPA 最終 MSM は省略していない。未検証 accumulator の受理や
  security parameter の低下は行っていない。
- 外部監査は未実施。本記録を資産用途の安全性保証として扱わない。

## 2. 既知の重要ポイント

### params digest
`params_digest(k)` は profile tag と `k` の識別子であり、params 内容の
digest ではない。params artifact の content pin には
`parse_and_validate(bytes, Some(sha256))` を使う。

### VK pinning と未承認 VK
magic や構造検証の成功は VK の認可ではない。未承認の decodable VK を拒否するには、
アプリケーションが独立に配布・固定した承認済み VK の SHA-256 digest を
`verify_pinned` / Nim `verifyPinned` に渡す。unpinned `verify` は caller VK を
信頼する低レベル関数であり、承認済み artifact の検証には使わない。自動承認は
行わない。

### Range Lookup
- `q_range * digit` は complex selector 必須（simple selector は
  vendored Lookup 入力で panic）。
- table 先頭は 0。inactive 行は 0 に写像する。
- 入力 Cell は equality-enabled 必須。
- 行重複検出は呼出側責任。`load_table` は 1 回だけ。
- 4-bit を opt-in 第一候補、8-bit は k>=9 の大規模回路に限定。

### verify-only
`halo2-ipa-verify-only` で `prepare` / `prove` / `pk_validate` シンボルを
除去し、`verify` / `verify_pinned` / `vk_validate` / `vk_validate_pinned` /
`proof_validate` / `instances_validate` を残す。params artifact 併用時も
同じ性質を確認した。

## 3. 非回帰監査（Rust）

| 対象 | 結果 |
|---|---|
| `cargo test --locked --lib` | 314 passed / 0 failed（branch 88 時点の全件。本ブランチは §3.1 の対象 suite を再実行） |
| `halo2_range_lookup` | 22 passed |
| `poseidon2_chip` | 24 passed |
| `poseidon2_halo2` | 32 passed（packed 追加後） |
| `halo2_ipa` | 54 passed |
| Groth16 | 2 passed |
| KZG を含む `halo2` | 84 passed |
| plonk_bn254 | 1 passed |
| `halo2_robustness` | 12 passed |
| `halo2_multi_fixture` | 1 passed |
| `groth16_prover` | 6 passed |
| `halo2_ipa_codec_robustness` | 14 passed |
| 同 + verify-only | 11 passed |
| external circuit example | 12 passed |
| Nim `test_halo2_ipa.nim` | 全 OK |

### 3.1 本ブランチ（canonical 一本化）の再検証

2026-11-29、canonical fixture 再生成後に実行した。native は Linux x86_64、
wasm は Node WASI / WebAssembly と headless Chromium、ICP は PocketIC。

| 検証 | 結果 |
|---|---|
| `cargo test --locked --lib halo2_ipa` | 54 passed / 0 failed |
| `cargo test --locked --test halo2_ipa_codec_robustness` | 14 passed / 0 failed |
| 同 `--features halo2-ipa-verify-only` | lib 10 / codec 11 passed |
| `cargo check --locked --examples` | pass |
| `nimble test -y` | 全 suite 成功（312 checks） |
| `ci/test_halo2_ipa_wasm.sh` | pass（wasm32-wasip1 / wasm32-unknown-unknown） |
| `ci/test_halo2_ipa_web.sh` | pass（Chromium Worker、`crossOriginIsolated=false`） |
| `ci/test_halo2_ipa_external_wasm.sh` | pass（外部 ChainCircuit Worker） |
| `ci/test_halo2_ipa_external_ic.sh` | pass（cold 3,709,715,998 / warm 311,292,672 instructions） |
| `ci/test_ic_branch85.sh` | pass（cubic cold 1,304,103,380 / warm 550,985,776、Poseidon2 cold 1,501,172,523 / warm 719,197,327） |
| `ci/test_ic_branch88_composite.sh` | pass |

`ci/test_ic_branch85.sh` の Poseidon2 arity 3 は `k = 8`（params artifact の
承認範囲 `8..=15` と既存性能基準に合わせる。API の最小 `k` は 7）。

## 4. verify-only シンボル / wasm

- `halo2-ipa-verify-only` release archive で
  `rustcrypto_halo2_ipa_bn254_prepare` / `..._prove` / `..._pk_validate`
  が **不在**。
- verify/validate 6 シンボルは存在。
- `halo2-ipa-verify-only,halo2-ipa-params-artifact-multi-verifier-only`
  でも同じ。
- wasm は `ic0` 5 関数のみを import し、prover/keygen・JS・Web Crypto・
  getrandom import を持たない。
- Range Lookup / composite wasm は 7.05〜7.10 MB。
  verify-only params artifact 埋込で 11.26 MB → 7.08 MB に削減。

## 5. 未実施・残存リスク

- Nim staticlink ICP は未計測。
- Browser Worker の複合回路 / Range Lookup は未計測。
- ICP k=14/15、8-bit 大規模 composite の ICP は未計測。
- PK 圧縮・分割配布・オンデマンド取得は未実装。
- cold 費用の完全な内訳分離は未実施。
- Range Lookup の 12/16-bit table、u80、checked limb addition は未実装。
- 時間計測は単発 run が多く、median/p95 は限定的。
- **外部監査・第三者レビューは未実施**。
