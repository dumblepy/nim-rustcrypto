# PLONK / BN254（genshi KZG / RCPLK1、0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** fixed PLONK/BN254
> verifier（genshi-core 0.3.0、KZG SRS、Keccak transcript、`RCPLK1` v1、module
> `rustcrypto/algorithm/plonk`、marker `PlonkBn254`、`plonk_bn254` archive、C ABI
> `rustcrypto_plonk_bn254_*`、旧 fixture `tests/fixtures/plonk_bn254_v1.hex`）は
> **完全削除** された。`genshi-core` / `genshi-math` 依存、旧 feature `bn254-legacy`、
> define `rustcryptoBn254Legacy`、旧 fetch task / asset も削除され、legacy shim・
> silent fallback は存在しない。新規の KZG backend は NOT ADOPTED / unsupported。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/plonk` は removed 診断で compile に失敗する。
- 旧 define は warning + 明示 compile-time error、旧 C ABI root の link は失敗する。
- 退役 archive ID `plonk_bn254` は manifest / 配布物から削除。旧 `RCPLK1` VK / proof /
  public input は受理されず、別 wire へ再割当しない。旧 fixture も tree から削除された。

## 移行先（#120 / ADR-0131）

旧 proof / VK / SRS / public input の変換ではなく、原 statement を再設計・再証明する。
cast / reduce / truncate / reinterpret / silent fallback は禁止する。

| 経路 | 正規 API / 例 | 内容 |
|---|---|---|
| Goldilocks / Plonky3 Hiding FRI external AIR | `Plonky3Backend[P]`、`examples/plonky3-external-air/src/plonk_bn254_migration.rs` | AIR `(11,1)` add、`(12,1)` mul-add、`(13,1)` u128 conservation。descriptor digest と expected public を consumer が外部 pin |
| Pasta / Zakura IPA | `Zakura` `ApprovedCircuit` + pinned VK/params、`examples/plonk-bn254-migration` | `0x2_2001`–`0x2_2003`。`vk_digest` / `params_digest` を独立 pin、非 canonical / trailing / wrong length を拒否 |

- 新 profile は旧 `RCPLK1` を受理せず、旧 verifier も存在しない。新 proof / VK / SRS は
  独立に生成・pin する。
- 詳細は [ADR-0131](adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md)、
  [PLONK/BN254 移行ガイド](engineering/plonk-bn254-migration-guide.md)、
  [移行 evidence](engineering/plonk-bn254-migration-evidence.md)（historical/current の
  区分は文書内の注記に従う）、[migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
- 移行例も experimental / 未監査 / production-blocked。Browser / JS / Node / PocketIC は
  現行テスト保証ではない。

## Security

- genshi / KZG / BN254 は削除済み。旧 proof の検証成功を新規認可に使わない。
- Goldilocks FRI は PQ-safe を自動主張せず、Pasta IPA / BLS12-381 は古典的仮定依存。
- どの正規 profile も独立監査済み・production 承認済みではない。
