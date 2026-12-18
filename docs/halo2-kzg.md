# Halo2 KZG / BN254（PSE/Axiom SHPLONK、0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** Halo2 KZG/BN254
> SHPLONK verifier（module `rustcrypto/algorithm/halo2`、marker `Halo2KzgBn254`、
> `halo2_kzg` archive、C ABI `rustcrypto_halo2_kzg_bn254_*`、`snark-verifier` /
> `halo2-axiom` / vendored `third_party/halo2-axiom-0.5.3` 依存、旧 feature
> `bn254-legacy`、define `rustcryptoBn254Legacy`、旧 fetch task / asset、旧 fixtures）は
> **完全削除** された。動作する legacy shim・silent fallback は存在しない。外部
> legacy BLS12-381 KZG も NOT ADOPTED / unsupported。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/halo2` は removed 診断で compile に失敗する。
- 旧 define は warning + 明示 compile-time error、旧 C ABI root の link は失敗する。
- 退役 archive ID `halo2_kzg` は manifest / 配布物から削除された。旧 `RCH2P1` /
  `RCH2V1` / `RCH2I1` / Blake2b SHPLONK wire は受理されず、別方式へ再割当しない。
- 旧 `params_validate` / `vk_validate` / `instances_validate` / `verify` API は存在しない。

## 移行先（#121 / ADR-0130）

data-only KZG VK/SRS/SHPLONK 互換は提供しない。lookup / copy / selector / gate /
public instance の意味を新回路で満たし、circuit / VK / params / AIR descriptor を
独立に生成・pin する。

| 経路 | 正規 API / 例 | 内容 |
|---|---|---|
| Pasta / Zakura IPA | `Zakura` の `ApprovedCircuit` + pinned VK/params、`examples/halo2-kzg-migration` | 現行単一回路 v1 と multi v2。compile-time 登録のみ、動的 VK bytes 取込なし |
| Goldilocks / Plonky3 Hiding FRI external AIR | `Plonky3Backend[P]`、`examples/plonky3-external-air` | AIR を consumer が再記述し descriptor / expected public を pin |

- 旧 proof / VK / params / instances / SRS の再利用・変換・cast・再解釈・再帰ラップは
  禁止する。旧 profile と新 profile は相互に proof を受理しない。
- 詳細は [ADR-0130](adr/ADR-0130-halo2-kzg-shplonk-abolition-pasta-fri-migration.md)、
  [Halo2 KZG migration guide](engineering/halo2-kzg-migration-guide.md)、
  [migration evidence](engineering/halo2-kzg-migration-evidence.md)、
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
- 移行例は consumer-owned で標準 bundle に含まれず、experimental / 未監査 /
  production-blocked。Native/WASI 実行と Bare は build/link-only で、Browser / JS /
  Node / ICP / PocketIC は現行テスト保証ではない（[ADR-0126](adr/ADR-0126-nim-centered-test-platform.md)）。

## Security

- Halo2 / KZG / BN254 の旧実装・依存 crate は現行 tree に存在しない。旧 proof の検証
  成功を新規認可に使わない。
- Goldilocks FRI は PQ-safe を自動主張せず、Pasta IPA / BLS12-381 は古典的暗号仮定に
  依存する。いずれも独立監査・production 承認済みではない。
