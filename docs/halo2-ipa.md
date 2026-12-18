# Halo2 IPA / BN254（0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** transparent
> Halo2 IPA/BN254 profile（module `rustcrypto/algorithm/halo2_ipa`、marker
> `Halo2IpaBn254`、`halo2_ipa` archive、C ABI `rustcrypto_halo2_ipa_bn254_*`、
> 内蔵 cubic / Poseidon2 circuit registry、`Poseidon2Chip`、`ApprovedCircuit` /
> `CircuitProfile` adapter、`halo2-ipa-verify-only` 等の feature、
> `halo2-axiom` / `halo2curves` 依存、旧 fixtures）は **完全削除** された。
> 旧 feature `bn254-legacy`、define `rustcryptoBn254Legacy`、旧 fetch task / asset も
> 削除され、動作する legacy shim・silent fallback は存在しない。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/halo2_ipa` は removed 診断で compile に失敗する。
- 旧 define は warning + 明示 compile-time error、旧 C ABI root の link は失敗する。
- 退役 archive ID `halo2_ipa` は `archives.json` / 配布物から削除された。旧 envelope
  magic `RCH2IPVK` / `RCH2IPPK` / `RCH2IPPF` / `RCH2IPIN` は受理されず、別方式へ
  再割当しない。
- 旧 Poseidon2 Halo2 gate / chip / circuit（`0x100+n`）、cubic（id 1）、外部回路 ID
  （`>= 0x10000`）、VK pinning / params artifact API は存在しない。
- 旧 Node WASI / Node `WebAssembly` / wasm-bindgen / Chromium Worker / Playwright /
  PocketIC の手順・測定値は historical であり現行テスト経路ではない
  （[ADR-0126](adr/ADR-0126-nim-centered-test-platform.md)）。

## 移行先

旧 proof / VK / PK / params / instances / 回路 ID / digest の再利用・変換・cast・
再解釈は禁止する。新しい回路、鍵、params、VK digest、domain separation を独立に
生成・pin する。

| 要件 | 正規 API / 例 | 制約 |
|---|---|---|
| transparent / IPA / Pasta | `Zakura`（`zakura.nim`、`Zakura` marker namespace、12 built-in circuits、`ZakuraCircuit`、`ZakuraPreparedKeys` / `ZakuraProof` / `ZakuraInstances` / `ZakuraDigest`） | BN254 Halo2 wire と非互換。Pasta IPA は古典的仮定依存で PQ-safe ではない |
| 外部回路 / Halo2 の構造を移植 | `Zakura` の compile-time `ApprovedCircuit` + pinned VK/params。`examples/zakura-external-circuit` 等 | 動的 circuit / 任意 VK bytes のロードなし。旧 gadget/chip API はない |
| Goldilocks / FRI | `Plonky3Backend[P]` external AIR。`examples/plonky3-external-air` | 必要に応じて statement を AIR へ再記述 |
| hash / Merkle / PRF gadget | HP-4 Plonky3 / HP-3 Zakura の正規 API、または必要時のみ BLS12-381 v2 experimental gadget | 成立しない capability は明示非対応。BN254 fallback なし |

- 詳細は [zakura.md](zakura.md)、[zakura-migration-guide.md](engineering/zakura-migration-guide.md)、
  [ADR-0127](adr/ADR-0127-zakura-pasta-migration.md)、
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
- 旧設計・測定・評価の記録は [ADR-0126](adr/ADR-0126-nim-centered-test-platform.md) /
  [halo2-ipa-performance.md](engineering/halo2-ipa-performance.md) 等に historical として
  残るが、現行 API ではない。

## Security

- いずれの正規移行先も未監査・production 未承認。Zakura / Pasta IPA の security は
  別評価であり、128-bit security を自動主張しない。
- Goldilocks FRI は hash / Fiat-Shamir / parameter / 量子攻撃を個別評価する必要があり、
  PQ-safe と無条件に主張しない。旧 BN254 proof の検証成功を新規認可に使わない。
