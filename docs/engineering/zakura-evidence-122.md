# Zakura 検証根拠

experimental / 未監査 / production-blocked。以下は #122 の記録時点の検証。
現行 HEAD の実行結果は正規 runner で確認する。

## 4. セキュリティ・negative・entropy・lifecycle・data provenance

- ローカル安全性レビュー: [`zakura-security-review.md`](zakura-security-review.md)
  （第三者監査ではない）。入力検証順序、canonical Fp、envelope binding、handle
  lifecycle、params artifact strict/pinned load、VK digest の限界、zeroization、
  entropy fail-closed、verify-only closure、`domain_tag` 非拘束警告、外部回路
  descriptor trust、side-channel caveat を記録。
- witness zeroization: built-in `prove` の decode/prove 通常エラー経路でも
  `witness_copy.zeroize()` を通すよう本ブランチで修正（panic unwind は保証しない）。
  Nim/caller/OS/allocator/crash dump のコピーは保証しない。
- params artifact: `RCZKURPS` strict load / sha256 / sha256 mismatch / truncation /
  trailing / noncanonical / pinned digest mismatch / cache count 4 + 16 MiB LRU /
  byte cap / concurrency を Rust unit と C ABI test で確認。C smoke と Nim test
  でも validate/load/負例を確認。
- constraint-level tests: `circuits.rs` 19 tests / `gadget_circuits.rs` 30 tests に
  より、range u64/u128 の境界値と non-boolean/inconsistent-step の constraint-level
  reject、Merkle32 left/right/wrong root/nonboolean、value conservation、
  conditional/equality/note/nullifier/arbitrary-depth Merkle の正負と秘密 witness
  非露出を確認。
- external example: compile-time `ApprovedCircuit` / C ABI / PRF / composite の
  61 passed（1 allowed ignore）を確認。circuit digest は out-of-band pin であり
  caller の自己申告を承認根拠にしない。
- provenance: upstream pin は `rustcrypto-ffi/Cargo.lock` と
  [`zakura-dependencies.md`](zakura-dependencies.md)（4.0.0、checksum、license）。
  第三者監査・第三者 KAT・independent cryptanalysis は存在しない。

## 5. 既知の制限・blocker・未実施範囲

1. **canonical VK/PK 永続 artifact（upstream blocker）**: upstream 4.0.0 に公開
   VK/PK serialization がなく、安全な checked codec / canonical key identity は
   存在しない。永続 VK/PK artifact、バージョン跨ぎの VK/PK 配布、prepared VK/PK
   cache、cold key load は **production-blocked**。非 upstream の Debug / memory
   dump / bincode を鍵 artifact にしない。代替として compile-time 回路 +
   deterministic keygen + 独立 pin した framed `vk_digest` を実装し、
   `ci/test_zakura_identity.sh` が同一 pinned upstream/build/target の fresh
   process 間で digest 再現・pinned 検証・改ざん拒否を確認する。ただし
   `vk_digest` は canonical VK wire ではなく、永続 VK/PK artifact ではない。
2. **独立監査・第三者 KAT・cross-implementation**: 未実施。ローカルレビューと
   self-generated regression / 既存 vector のみ。本番・実資産用途は承認しない。
3. **GitHub Actions / 外部環境**: Actions 実行・PR/merge・branch protection /
   ruleset・Docker build・macOS arm64 実機・公開 release/tag/asset upload・
   第三者 consumer 実環境は本環境の作業・完了条件外であり未実施。
4. **ICP / Browser / JS / mobile runtime**: #128 以降の受入範囲外。Bare Wasm は
   Build-only であり実行 PASS ではない。ICP 実行は保証しない。`0x2_0003` ICP は k=14 init 時間により blocked
   （代表経路は `0x2_0004`、ADR-0125）。
5. **性能の適用範囲**: §3 は 4 circuits の同一-source Native/WASI 計測。
   range-u128 / Merkle / arbitrary-depth / external composite の Native/WASI
   正式比較や、WASI linear memory / Wasmer RSS、MT/Udon/Bento ablation は未計測。
   Rust FFI probe は Native 11 circuits のみ。
6. **MT / Udon / Bento**: single-thread baseline を採用し、Native parallel/MT は
   既定にしない。Udon/Bento は PoC のままで proof engine に採用しない。
7. **非対応**: 汎用 lookup gadget は未提供（range は boolean decomposition）。
   Poseidon arity 0..12 は旧 profile と非同一起源で自動対応なし。
   circuit id 4 の `domain_tag` は in-circuit 拘束されず、認可境界に使わない。
8. **verify-only の内部 helper**: upstream `keygen_vk` の共有 `SynthesisBackend`
   により `plonk::prover::WitnessCollection` / `AdviceWitness` の generic helper
   が final wasm に残る場合がある。`create_proof` / `keygen_pk` / `Prover` root /
   PK / prover RNG は含まれないことを archive/final wasm policy と `nm` で確認する。


## 再現

[Zakura security review](zakura-security-review.md)、
[対応範囲](zakura-capability-audit.md)、
[移行ガイド](zakura-migration-guide.md)、
[runbook](test-platform-runbook.md) を参照する。
旧測定・受入の詳細は [整理前の記録](https://github.com/dumblepy/nim-rustcrypto/blob/eb3cb10980fc580143a85f2a5448ec319ea4362c/docs/engineering/zakura-evidence-122.md) を参照する。
