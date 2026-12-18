# Poseidon2 / BN254（0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** HP-2 Poseidon2/BN254
> （Noir/Barretenberg framing）、module `rustcrypto/algorithm/poseidon2`、marker
> `Poseidon2Bn254`、`poseidon2` archive、C ABI `rustcrypto_poseidon2_bn254_*`、
> R1CS gadget（`poseidon2_gadget.rs`）、Halo2 chip/gate/circuit
> （`poseidon2_chip.rs` / `poseidon2_halo2.rs` / `poseidon1_halo2.rs`）、
> `halo2_ipa`/`halo2_kzg` の関連回路、旧 feature / define / fetch task / asset は
> **完全削除** された。動作する legacy shim・silent fallback は存在しない。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/poseidon2` / 旧 `halo2` / `halo2_ipa` は removed 診断で
  compile に失敗する。
- 旧 define `-d:rustcryptoBn254FieldOnly` / `-d:rustcryptoBn254Legacy` は warning +
  明示 compile-time error。旧 C ABI root の link は失敗する。
- 退役 7 archive ID（`poseidon`, `poseidon2`, `groth16`, `groth16_prover`,
  `plonk_bn254`, `halo2_kzg`, `halo2_ipa`）は manifest / 配布物から削除された。
- 独立 BN254 bundle に hash / circuit / gadget API は含まれない
  ([bn254.md](bn254.md))。

## 移行先

旧 Poseidon2/BN254 digest、sponge、round constants、R1CS/Halo2 gadget は再利用・変換
できない。同じ 32 byte でも別 profile であり、cast / truncate / `mod p` reduce /
endianness 反転は禁止する。

| 用途 | 第一候補（HP-4 / Plonky3） | 第二候補（HP-3 / Zakura） | 非対応・制約 |
|---|---|---|---|
| application hash / sponge | `Plonky3Backend[P]` の application sponge（Goldilocks Poseidon2 width 12、upstream `Pad10Sponge` + domain increment） | `Zakura` の circuit hash / typed digest | framing が異なる。旧 Noir/Barretenberg framing と非互換 |
| Merkle | Plonky3 ordered binary Merkle compression（sentinel `p-1`） | Zakura circuit（用途別 arity） | 旧 BN254 Merkle root / 深さ / domain を再利用しない |
| preimage digest | Plonky3 application/preimage profile（用途で framing を固定） | `Zakura.poseidonPreimageDigest`（fixed arity 2） | 可変長任意入力の暗黙対応はない |
| R1CS / Halo2 circuit / gadget | Plonky3 application AIR として再記述 | `Zakura` `ApprovedCircuit` + pinned VK/params | 旧 gadget / chip / circuit ID は存在しない |
| PRF / keyed hash | 用途別 Plonky3 / Zakura 正規 API | BLS12-381 v2 experimental gadget（必要時のみ） | 旧 BN254 PRF の再利用禁止。未対応は明示エラー |

- Pasta Poseidon `P128Pow5T3` は fixed arity 2 の preimage circuit と他の circuit の
  arity を混同しない（[hash-profiles.md](hash-profiles.md)）。
- 新しい proof / circuit / VK / params / proof / fixture は独立に生成・pin する。
- 移行例: `examples/plonky3-external-air`、
  `examples/zakura-external-circuit`、[zakura-migration-guide.md](engineering/zakura-migration-guide.md)。
- 一般原則: [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
- 旧設計・KAT の記録は [hash-profile-kat.md](engineering/hash-profile-kat.md) 等に
  historical / superseded として残る。

## 非対応・安全性

- 旧 HP-2 の wire / parameter / KAT / gadget 互換は提供しない。
- 独立監査なし・production 未承認。単一 field element digest の generic collision は
  約 127.5-bit、128-bit security を主張しない。FRI が自動的に PQ-safe になるわけでは
  ない。旧 BN254 Halo2/ICP/Browser の記録は historical であり現行テスト保証ではない。
