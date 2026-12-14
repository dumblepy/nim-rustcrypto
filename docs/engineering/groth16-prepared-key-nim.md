# Groth16 / BLS12-381 v2 prepared-key Nim wrapper

状態: **experimental implementation**。production 承認ではなく、独立監査も
未完了（Gate D 未了）。本ドキュメントは Nim wrapper の API・lifecycle・cap・
concurrency 契約だけを記述し、性能値や安全性の新しい主張は行わない。

- 日付: 2026-12-12
- 対象 profile: `groth16-bls12381-rccirb2-rcg16b2`
  （circuit `RCCIRB2`、PK `RCG16B2K`、proof `RCG16B2P` 276 B、VK `RCG16B2V`）
- 正本: [ADR-0121](../adr/ADR-0121-groth16-prepared-key-c-abi.md)
- C ABI / Rust 側 evidence:
  [groth16-prepared-key-ffi](groth16-prepared-key-ffi.md)
- 関連: [ADR-0120](../adr/ADR-0120-groth16-prepared-key-cache.md) /
  [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) /
  `docs/groth16-bls12381.h`

> `SETUP=development-fixed-seed-NOT-PRODUCTION`。Nim の `setup` は開発用の
> 単一参加者 setup であり、ceremony の成果物でも本番鍵でもない。

## 1. 対象モジュールと C ABI 対応

Nim 側は次の 2 ファイルで構成する。

| ファイル | 役割 |
|---|---|
| `src/rustcrypto/algorithm/ffi/groth16_bls12381_prover.nim` | raw `importc` 宣言（link 登録を含む） |
| `src/rustcrypto/algorithm/groth16_bls12381_prover.nim` | high-level API |

raw 宣言は exact 名で次の 6 個を公開する。いずれも
`--features groth16-bls12381-prover` でビルドした prover archive にのみ存在し、
verify-only 配布物にはリンクしない。

```text
rustcrypto_groth16_bls12381_prepare
rustcrypto_groth16_bls12381_prepared_prove
rustcrypto_groth16_bls12381_prepared_release
rustcrypto_groth16_bls12381_prepared_count
rustcrypto_groth16_bls12381_prepared_bytes
rustcrypto_groth16_bls12381_prepared_clear
```

Nim raw proc:

```nim
proc groth16Bls12381PrepareRaw*(...): cint
proc groth16Bls12381PreparedProveRaw*(...): cint
proc groth16Bls12381PreparedReleaseRaw*(handle: uint64): cint
proc groth16Bls12381PreparedCountRaw*(): csize_t
proc groth16Bls12381PreparedBytesRaw*(): csize_t
proc groth16Bls12381PreparedClearRaw*(): cint
```

乱数 callback は既存 `Groth16Bls12381RandomCallback`
（`proc(output: ptr uint8; length: csize_t): cint {.cdecl.}`）を再利用する。
high-level の `prepare` / prepared `prove` は既存 `prove` と同じ `hostRandom`
（`std/sysrand`）を使う。

## 2. 公開 API

```nim
type
  Groth16Bls12381PreparedKey* = object
    handle*: uint64

const Groth16Bls12381MaxPreparedKeys* = 8
```

| API | 契約 |
|---|---|
| `Groth16Bls12381Prover.prepare(circuit, provingKey): Groth16Bls12381PreparedKey` | `RCG16B2K` を 1 回 decode し、非ゼロ handle を返す |
| `Groth16Bls12381Prover.prove(prepared, circuit, publicInputs, witness)` | live handle で `RCG16B2P`（276 B）を生成 |
| `Groth16Bls12381Prover.release(prepared)` | handle を 1 回だけ解放し、成功時に `handle = 0` |
| `Groth16Bls12381Prover.preparedCount()` | live handle 数（観測用） |
| `Groth16Bls12381Prover.preparedBytes()` | live handle が保持する canonical `RCG16B2K` bytes 合計（観測用） |
| `Groth16Bls12381Prover.clearPrepared()` | 全 handle を破棄（冪等） |

既存 `Groth16Bls12381Prover.setup` / `prove(circuit, provingKey, ...)` の
挙動・status・envelope は変更していない。prepared `prove` は同じ回路・入力に
対して同じ `RCG16B2P` envelope を生成する（乱数により proof bytes 自体は
都度異なる）。

### 2.1 `prepare`

- `provingKey.len` は `0 < len <= Groth16Bls12381ProverMaxKeyBytes`
  （16 MiB）でなければ `ValueError`。
- `circuit.toBytes()` が `Groth16Bls12381MaxCircuitBytes`（64 KiB）を超える場合は
  `ValueError`。
- 以降の検証（magic / codec / profile / revision / circuit digest /
  canonical circuit bytes / query 長 / 点検証）は C ABI が `prove` と同一に
  行う。非ゼロ status は `raiseRustCryptoStatus` により `ValueError`。
- C ABI が `OK` を返したのに handle が 0 の場合は `ValueError`（防御的検査）。

### 2.2 prepared `prove`

- `handle == 0` は C 呼び出し前に `ValueError`。
- `publicInputs.len == circuit.publicCount`、
  `witness.len == circuit.privateCount` を要求。
- public input / witness は既存 `prove` と同じく canonical `Fr` のみ許可。
  非 canonical は `ValueError`。
- 回路 bytes の長さ上限も既存 `prove` と同様に検査する。
- C ABI が `OK` のときだけ proof を返す。失敗時は `ValueError` を送出し、
  `prepared.handle` は変更しない（handle は live のまま）。
- 無効・解放済み・clear 済み handle は `INVALID_PARAMETER` (15) に対応する
  `ValueError`。

### 2.3 `release`

- `handle == 0` は `ValueError`。
- C ABI が `OK` を返したときだけ `prepared.handle = 0`。
- double release（すでに 0、または未知 handle）は `INVALID_PARAMETER` に
  対応する `ValueError`。
- release は in-flight の prepared proof を中断しない（C ABI 側で `Arc` が
  生存する）。

## 3. 使用例

```nim
import rustcrypto/algorithm/[groth16_bls12381, groth16_bls12381_prover]

var circuit = Groth16Bls12381Prover.circuit(1, 1)
let secret = circuit.privateInput(0)
let squared = circuit.mul(secret, secret)
circuit.enforceEqual(squared, circuit.publicInput(0))

let keys = Groth16Bls12381Prover.setup(circuit)   # development setup
var prepared = Groth16Bls12381Prover.prepare(circuit, keys.provingKey)
try:
  for _ in 0 ..< 10:
    let proof = Groth16Bls12381Prover.prove(
      prepared, circuit, [fr(9)], [fr(3)]
    )
    doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
finally:
  if prepared.handle != 0:
    Groth16Bls12381Prover.release(prepared)
```

handle は live な間、同じ回路に対して何度でも再利用できる。key material は
公開素材であり zeroize しない（C ABI と同じ）。

## 4. lifecycle

```text
prepare(circuit, pk)
  -> handle != 0 (live)
       prove(prepared, ...)  # 0 回以上
       prove(prepared, ...)  # 失敗しても handle は live のまま
  -> release(prepared)      # exactly once, handle = 0
```

- handle 0 は常に invalid。`prepare` は成功時のみ非ゼロ handle を返す。
- release は exactly once。二重 release は `ValueError`。
- `clearPrepared` は全 handle を破棄する。以後の旧 handle は invalid。
  `clearPrepared` 自体は冪等で、成功時は常に `OK`。
- clear 後に `release` / `prove` すると `ValueError`。Nim wrapper は
  clear 済み handle を自動的に 0 に書き換えない（呼び出し側の
  `Groth16Bls12381PreparedKey` はそのまま残る）。不要になった変数は
  呼び出し側で破棄する。
- 失敗した `prepare` は entry を格納しない。`preparedCount` /
  `preparedBytes` は増えない。

## 5. resource cap

- 同時に live な handle は最大 **8**（`Groth16Bls12381MaxPreparedKeys`）。
- live handle が保持する canonical `RCG16B2K` envelope 長の合計は最大
  **64 MiB**。
- どちらかを超える `prepare` は `RESOURCE_LIMIT` (28) に対応する
  `ValueError` を送出し、何も格納しない。
- cap は process-global。release / clear で回復する。
- `preparedBytes` は canonical envelope 長の合計であり、RSS や in-memory の
  parsed key サイズではない。多数の大きな PK を保持すると実メモリは cap を
  超え得る。
- 8 / 64 MiB は C ABI と同一の値であり、Nim 側で別 cap を設けていない。

## 6. concurrency

- C ABI はスレッドセーフである。registry は `Mutex` で保護され、
  `prepared_prove` は lock 下で parsed key の `Arc` を clone してから
  unlock する。in-flight proof 中に他スレッドが release / clear しても
  use-after-free にならない。
- 同じ数値 handle を複数スレッドから同時に `prepared_prove` してよい。
- Nim wrapper は追加の lock を持たない。`Groth16Bls12381PreparedKey` は
  単なる `uint64` であり、**同じ `var` 変数を複数スレッドから同時に
  release したり書き換えたりしない**こと。並行に使う場合は handle 値を
  各スレッドへコピーして渡し、release は 1 スレッドだけが行う。
- double release の競合は C ABI が `INVALID_PARAMETER` を返し、Nim 側は
  片方だけ `ValueError` を受け取る。これは error であり UB ではない。
- Rust panic は C ABI の `catch_unwind` で境界を越えない。

## 7. v1 非互換

- これは **v2 専用** API である。旧 revision 1 の
  `rustcrypto_groth16_bls12381_key_prepare` /
  `rustcrypto_groth16_bls12381_key_release` /
  `rustcrypto_groth16_bls12381_prove_prepared` は存在せず、互換 alias も
  作っていない。
- `RCCIRB1` circuit bytes、`RCG16B1K/P/V` 鍵・proof、codec version 1 は
  全入口で fail closed に拒否される。magic の書き換えによる移行はない。
- old handle の再利用、自動変換、runtime fallback は行わない。

## 8. 検証

```sh
cd /application
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381_prover.nim
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381.nim
```

Nim test は square circuit で次を検証する。

- `prepare` → `prove` → `verify`、同一 handle での複数回 `prove`。
- release 後の `prove` と double release が `ValueError`。
- 8 handle 上限、9 個目の `ValueError`、release 後の回復。
- wrong circuit / wrong key / empty key / invalid handle 0 / 未知 handle。
- `clearPrepared` 後の `prove` / `release`、clear の冪等性。
- `preparedCount` / `preparedBytes` の増減と clear 後の 0。

64 MiB cap の実測は C ABI 側 test
（`rustcrypto-ffi/tests/groth16_bls12381_ffi.rs`）で行っており、Nim test では
8 handle cap のみを検証する。

## 9. 非主張 / NOT MEASURED

- **NOT MEASURED**: Nim 経由の `prepare` / prepared `prove` の p50/p95。
  C ABI の Rust benchmark（`groth16-prepared-key-ffi`）は Nim binding の
  性能を保証しない。
- **NOT MEASURED**: macOS / mobile / wasm / WASI / ICP での Nim prepared-key
  動作と性能。本ドキュメントの検証は native Linux x86_64 の Nim test のみ。
- 本モジュールは production の安全性・性能承認ではない。第三者監査、
  独立暗号レビュー、ceremony / key provenance、release 承認、strict 128-bit
  の再評価は **Gate D** の未完了項目である。
- `setup` は development single-party setup であり、本番鍵・ceremony の
  証拠ではない。実資産に使用しない。
- 単一 `Fr` digest を strict 128-bit と表示しない。
- 暗号パラメータ、制約、Merkle depth、range、canonical 検査を性能のために
  弱めていない。
