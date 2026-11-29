# セキュリティレビュー・非回帰監査

Halo2 IPA / Poseidon2 / Range Lookup / verify-only の内部レビューと
非回帰監査の要約。**外部監査ではない**。数値の詳細は
[`halo2-ipa-performance.md`](halo2-ipa-performance.md) と
[`ic-performance.md`](ic-performance.md) を参照。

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
- VK digest pin は引き続き必須。現行 17 列/66 行形状では旧 V1/V2 payload を
  V2 magic に relabel しても decode できないが、これは偶発的な拒否であり
  認可境界ではない。
- Poseidon2 の全 round、IV、padding、未使用 rate/capacity lane、
  copy constraint、digest、秘密入力 binding は維持している。
- Range Lookup は固定 table、`complex_selector`、入力 Cell への copy
  constraint を使い、witness で selector/table を変更できない。
  悪意 digit、再構成改変、selector 省略、table 0 欠落を負例で拒否した。
- IPA 最終 MSM は省略していない。未検証 accumulator の受理や
  security parameter の低下は行っていない。
- 外部監査は未実施。本記録を資産用途の安全性保証として扱わない。

## 2. 既知の重要ポイント

### VK pinning
`params_digest(k)` は profile tag と `k` の識別子であり、params 内容の
digest ではない。params artifact の content pin には
`parse_and_validate(bytes, Some(sha256))` を使う。

### 旧 artifact
旧 V1-magic Poseidon2 鍵は拒否する。旧 payload の V2 magic relabel は
現行形状では decode できないが、これは偶発的な拒否であり、任意の
decodable な未承認 V2 VK を拒否するには VK digest pin が必要。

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
| `cargo test --locked --lib` | **314 passed / 0 failed** |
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
