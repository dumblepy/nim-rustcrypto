# Poseidon / BN254（0.4.0 で削除）

> **REMOVED in 0.4.0（breaking cutover, Branch 129 / #129）。** HP-1 Poseidon/BN254、
> module `rustcrypto/algorithm/poseidon`、marker `PoseidonBn254`、
> `poseidon` archive、C ABI `rustcrypto_poseidon_bn254_*`、Cargo feature
> `bn254-field-only` / `bn254-legacy`、Nim define
> `rustcryptoBn254FieldOnly` / `rustcryptoBn254Legacy`、旧 fetch task / asset は
> **完全削除** された。現行 tree・標準 bundle・独立 BN254 bundle のいずれにも
> 実装・FFI binding・動作する shim・silent fallback は存在しない。

## 0.4.0 の挙動

- `import rustcrypto/algorithm/poseidon` は removed 診断を出して compile に失敗する。
- 旧 define `-d:rustcryptoBn254FieldOnly` / `-d:rustcryptoBn254Legacy` は warning と
  代替案を示した上で compile-time error になる（`-d:rustcryptoBn254` との同時指定でも
  失敗）。
- 旧 C ABI root は削除され、旧 archive `poseidon` は `archives.json` と配布物から
  削除された。旧 archive/asset の混入・参照は fail closed で拒否される。
- 独立 BN254 bundle（`-d:rustcryptoBn254` / Cargo `minimal,bn254`）にも hash API は
  含まれない。独立化は Fr canonical codec と G1/G2 validation のみを保持する
  ([bn254.md](bn254.md))。

## 移行先（HP-1 の代替）

BN254 Fr の digest は別 profile へ **相互変換しない**。cast / truncate / reduce /
endianness 反転 / 再解釈は禁止する。statement と domain を再設計し、新規に KAT と
fixture を固定する。

| 用途 | 第一候補 | 第二候補 | 制約 |
|---|---|---|---|
| application sponge / hash | HP-4 Goldilocks / Plonky3 `Plonky3Backend[P]` の application sponge | HP-3 Pasta / Zakura の circuit hash | framing / domain / arity が異なる。旧 digest の変換禁止 |
| Merkle compression | HP-4 Plonky3 Merkle compression | HP-3 Zakura circuit / 固定 arity digest | 旧 BN254 Merkle root を再利用しない |
| circuit 内 hash/gadget | Plonky3 application AIR の制約 | Zakura circuit / gadget | 成立しない capability は明示非対応 |
| PRF / その他の hash 用途 | 用途別に Plonky3 / Zakura の正規 API を評価 | BLS12-381 v2 gadget（experimental） | 旧 BN254 PRF/gadget の再利用禁止。未対応機能は明示エラー |

- HP-4 の正規 API・KAT は [hash-profiles.md](hash-profiles.md) と
  [plonky3.md](plonky3.md)、移行例は `examples/plonky3-external-air`。
- HP-3 の正規 API は `Zakura.poseidonPreimageDigest`（fixed arity 2）等、
  [zakura.md](zakura.md) と [zakura-migration-guide.md](engineering/zakura-migration-guide.md)。
- 移行の一般原則・禁止事項は
  [migration-bn254-field-profiles.md](migration-bn254-field-profiles.md)。
- 旧設計・KAT の記録は [hash-profile-kat.md](engineering/hash-profile-kat.md) と
  [bn254-field-only-evidence.md](engineering/bn254-field-only-evidence.md) に
  historical / superseded としてのみ残る。

## 非対応・安全性

- 旧 HP-1 の wire / parameter / KAT 互換は 0.4.0 では提供しない。0.3.x 以前の固定版を
  参照する場合も新規資産の認可に使わない。
- 0.4.0 のどの profile も独立監査済みではなく production 承認もない。単一 field
  element digest の generic collision 上限は約 127.5-bit であり、128-bit security を
  自動的に主張しない。FRI も PQ-safe とは限らない。
- BN254 曲線の安全性警告と hash の攻撃面は別である。本削除は依存分離方針によるもので、
  「BN254 Fr hash が破られた」という主張ではない。
