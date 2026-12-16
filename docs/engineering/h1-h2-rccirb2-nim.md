# H1/H2 `RCCIRB2` Nim wrapper（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **V2-CUTOVER 追記（2026-12-11）:** 本文の `_v2` Nim module/define は履歴である。
> 現在は [ADR-0118](../adr/ADR-0118-groth16-bls12381-v2-cutover.md) により
> canonical `groth16_bls12381_prover` module と
> `-d:rustcryptoGroth16Bls12381Prover` のみを使う。`...ProverV2` と
> `groth16-bls12381-hash` は削除された。

- status: **experimental / C ABI + Nim only**
- scope: `RCCIRB2` revision-2 circuit builder、Poseidon / Merkle32 opcode、
  development single-party setup、prove、既存 verifier による verify
- non-scope: production ceremony、audit、strict 128-bit claim、WASM、
  Browser Worker、WASI、ICP/PocketIC、consumer 配布

この文書は #124 の H1/H2 を Nim 側へ接続した結果を記録する。Rust の
`RCCIRB2` parser/synthesis と additive C ABI roots は既存の experimental
実装をそのまま利用し、revision 1 (`RCCIRB1`) の semantics、既存 C ABI、
default `full` graph、verifier archive は変更していない。

---

## 1. 追加・変更ファイル

| 種別 | パス | 内容 |
|---|---|---|
| NEW | `src/rustcrypto/algorithm/ffi/groth16_bls12381_prover_v2.nim` | v2 setup/prove の raw C ABI 宣言と archive リンク |
| NEW | `src/rustcrypto/algorithm/groth16_bls12381_prover_v2.nim` | `RCCIRB2` typed builder、setup/prove、witness clear |
| MOD | `src/rustcrypto.nim` | 既存 `rustcryptoGroth16Bls12381Prover` opt-in 配下で v2 module を export |
| NEW | `tests/algorithm/test_groth16_bls12381_prover_v2.nim` | builder / setup / prove / verify / negative tests |
| NEW | `docs/engineering/h1-h2-rccirb2-nim.md` | 本稿 |

Rust source、Cargo manifest/lock、既存 C ABI、revision-1 Nim module は
変更していない。

---

## 2. ビルド前提

v2 の C ABI symbol は `groth16-bls12381-hash` feature 配下でのみ存在する。
`groth16-bls12381-hash` は `groth16-bls12381-prover` を含むが、逆は成り立た
ない。**`full,groth16-bls12381-prover` だけでは v2 symbol が archive に
入らない。**

実測に使用したコマンド:

```sh
cd /application
cargo build --manifest-path rustcrypto-ffi/Cargo.toml --locked --release \
  --lib --features full,groth16-bls12381-hash
python3 rustcrypto-ffi/tools/build_archives.py \
  --target linux-x86_64 --profile release
nim r --hints:off --warnings:off \
  src/rustcrypto/tools/sync_local_rustcrypto_ffi.nim
```

sync 後の
`src/rustcrypto/vendor/rustcrypto-ffi/linux-x86_64/release/librust_crypto_ffi_groth16_bls12381_prover.a`
に次の symbol が含まれることを確認した。

```text
rustcrypto_groth16_bls12381_v2_setup
rustcrypto_groth16_bls12381_v2_prove
```

---

## 3. Nim API

`src/rustcrypto.nim` では既存の opt-in とは別の define で export する。
v1-only prover bundle に v2 symbol を要求しないため、v2 は明示 opt-in とする。

```nim
when defined(rustcryptoGroth16Bls12381):
  # ...
  when defined(rustcryptoGroth16Bls12381Prover) and not defined(wasm32):
    import ./rustcrypto/algorithm/groth16_bls12381_prover
    export groth16_bls12381_prover
  when defined(rustcryptoGroth16Bls12381ProverV2) and not defined(wasm32):
    import ./rustcrypto/algorithm/groth16_bls12381_prover_v2
    export groth16_bls12381_prover_v2
```

直接 import する場合:

```nim
import rustcrypto/algorithm/[groth16_bls12381, groth16_bls12381_prover_v2]
```

### 3.1 型

| 型 | 用途 |
|---|---|
| `Groth16Bls12381ProverV2` | namespace marker。`Groth16Bls12381ProverV2.setup(...)` 等 |
| `Groth16Bls12381CircuitV2` | witness-independent `RCCIRB2` circuit |
| `Groth16Bls12381WireV2` | slot index（public → private → op result） |
| `Groth16Bls12381KeyPairV2` | `RCG16B2K` proving key と `RCG16B1V` verifying key |

revision 1 の型とは別名にしてあり、両 module を同時に import できる。

### 3.2 builder

```nim
var circuit = Groth16Bls12381ProverV2.circuit(publicCount = 1, privateCount = 2)
let digest = circuit.poseidon(
  circuit.privateInput(0), circuit.privateInput(1)
)
circuit.enforceEqual(digest, circuit.publicInput(0))
```

利用できる method:

- `circuit(publicCount, privateCount)`
- `publicInput(index)`, `privateInput(index)`
- `constant(fr)`, `add(a, b)`, `mul(a, b)`, `enforceEqual(a, b)`
- `enforceRange(value, bits)`（`1..128`）
- `select(selector, yes, no)`
- `boundedSum(values, bits)`
- `poseidon(a, b)`（2 入力固定）
- `merkleRoot32(leaf, siblings, directions)`（depth 32 固定）
- `toBytes()`, `estimatedConstraints()`, `operationCount()`

`boundedSum` と builder の各失敗は transactional である。検証はすべて
circuit の変更前に行い、`boundedSum` の途中失敗時は operations / node count /
cost を復元する。失敗した builder call の後に部分的な op が残らないことは
テストで確認している。

### 3.3 setup / prove / clearWitness

```nim
let keys = Groth16Bls12381ProverV2.setup(circuit)

var witness = [left, right]
let publicInputs = [poseidonOutput]
let proof = Groth16Bls12381ProverV2.prove(
  circuit, keys.provingKey, publicInputs, witness
)
Groth16Bls12381ProverV2.clearWitness(witness)

doAssert proof.len == Groth16Bls12381ProofV1Len       # 276
doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, publicInputs)
```

- `setup` は development single-party であり、ceremony / key provenance を
  持たない。
- `prove` は public input / witness の長さと canonical `Fr` を Nim 側でも
  検証する。
- proof (`RCG16B1P`) と VK (`RCG16B1V`) は revision 1 と同じ envelope なので、
  v2 専用 verifier を追加せず既存の `Groth16Bls12381.verify` を使う。
- `clearWitness` は caller-owned witness array を volatile write で消去する。
  他の copy は caller の責任である。

---

## 4. `RCCIRB2` wire contract

```text
magic                8   "RCCIRB2\0"
public count         u32 big-endian
private count        u32 big-endian
operation count      u32 big-endian
operations[]         ...

operation:
tag                  u8
aux                  u8
argument count       u16 big-endian   ← revision 1 の u8 ではない
arguments[]          u32 big-endian wire index
constant             32 bytes (tag 0 のみ)
```

| tag | 意味 | argc | aux | cost |
|---|---|---|---|---|
| 0 | constant | 0 | 0 | 1 |
| 1 | add | 2 | 0 | 2 |
| 2 | mul | 2 | 0 | 2 |
| 3 | equal | 2 | 0 | 2 |
| 5 | range | 1 | 1..128 | 768 |
| 6 | select | 3 | 0 | 6 |
| 7 | poseidon | 2 | `1` | 234 |
| 8 | merkle32 | 65 | `1` | 7584 |

resource limit:

| 定数 | 値 |
|---|---|
| public / private 各入力数 | 1..256 / 0..256 |
| operation count | 1024 |
| constraint cost 合計 | 32768 |
| circuit bytes | 65536 |
| proving key bytes | 16 MiB |

`merkleRoot32` は leaf + 32 siblings + 32 directions の計 65 wire を要求する。
direction `0` は current node が左、`1` は右。level 0 が leaf 隣接。depth 0 /
31 / 33 や siblings と directions の長さ不一致は builder が拒否する。
Poseidon は 2 入力固定であり、それ以外の arity は受け付けない。

constant は canonical 32-byte big-endian BLS12-381 `Fr` のみを受け付け、
modulus 以上は silently reduce しない。

### 4.1 pinned hash profile / revision

```text
profile               Neptune / Filecoin Poseidon
field                 BLS12-381 Fr
width t               3 (arity 2 + capacity 1)
R_F / R_P             8 / 55
S-box                 x^5
domain tag            3
output                state[1]
HASH_PROFILE_ID       1
HASH_PROFILE_REVISION 1
HASH_PROFILE_AUX      1
```

tag 7/8 の `aux` は Nim builder が常に `1` を設定する。呼び出し側が別の
parameter set を選ぶ API は提供しない。

---

## 5. tests

### 5.1 実行コマンドと結果

```sh
cd /application
nim c -r --hints:off --warnings:off --path:src \
  tests/algorithm/test_groth16_bls12381_prover_v2.nim
```

結果:

```text
[Suite] Groth16 BLS12-381 prover v2
  [OK] Poseidon v2 setup, prove and existing verify roundtrip
  [OK] Poseidon v2 rejects a wrong public input and wrong witness
  [OK] v2 proving key is bound to circuit, profile, revision and codec
  [OK] v2 rejects non-canonical public inputs, witnesses and constants
  [OK] Merkle32 v2 builder serialization and negative arity
  [OK] Merkle32 v2 resource cap is enforced transactionally
  [OK] Merkle32 v2 setup, prove and existing verify roundtrip
  [OK] v1 and v2 circuit magics are never accepted across revisions
  [OK] builder validates bounds and failed calls are transactional
  [OK] caller-owned witness can be cleared
```

- **10 passed / 0 failed**
- 指定コマンドは `--warnings:off` のため warning 出力なし。
- Merkle32 の 7,584-constraint setup/prove/verify も実行し、PASS したため
  skip していない。
- `src/rustcrypto.nim` 経由の export は
  `-d:rustcryptoGroth16Bls12381 -d:rustcryptoGroth16Bls12381ProverV2` で
  umbrella compile/run を別途確認した。

### 5.2 自己生成 regression vector

Poseidon / Merkle32 の期待値は pinned profile の Rust native helper
(`native_poseidon` / `native_merkle_root32`) から生成した自己回帰 vector で
あり、第三者 KAT ではない。

```text
poseidon([1, 2]) =
  6d6f8106657f1f4d7babcbaf436a9d7669c04e726e5896d89317d9833e5fa9be

merkle_root32(
  leaf = 7,
  siblings = 100..131,
  directions[i] = (i % 3 == 0)
) =
  7380346e644c7ac0783d8c80ce7bd2aa8697742d434e40db5966eb552faf78d6
```

### 5.3 coverage

| ケース | 内容 |
|---|---|
| Poseidon honest | public output + private 2 inputs で setup/prove/verify |
| Poseidon wrong public | 既存 verifier が reject |
| Poseidon wrong witness | prove が reject |
| key binding | circuit digest / hash profile / hash revision / key codec version の tamper を reject |
| non-canonical field | public input / witness / constant を Nim と Rust の両側で reject |
| Merkle32 serialization | magic / header / tag / aux / u16 argc / 65 args / equal op |
| Merkle32 negative arity | siblings 31 / directions 31 を reject、circuit 不変 |
| Merkle32 cap | 4 statement は成功、5 個目は失敗し circuit 不変 |
| Merkle32 roundtrip | mixed direction 列（`i % 3 == 0`）で setup/prove/verify。all-left/right は Rust 側 test の範囲 |
| Merkle wrong direction / sibling | prove が reject |
| v1/v2 magic | v2 は `RCCIRB1` を、v1 は `RCCIRB2` を parse 段階で reject |
| builder bounds | 入力数、index、range bits、空 boundedSum |
| transactionality | 途中失敗後に operations / cost が変化しない |
| witness clear | caller-owned array が zero になる |

---

## 6. 非主張（non-claims）

- **experimental**。production approval、release 承認、実資産用途を意味しない。
- 独立監査、独立暗号レビュー、audit mapping は未了。Gate D を完了していない。
- setup は single-party development setup であり、ceremony、transcript、
  participant 管理、key provenance を持たない。
- 単一 BLS12-381 `Fr` digest / Merkle root の generic collision bound は
  約 127.5-bit 以下であり、**strict 128-bit とは表示しない**。
- 自己生成 regression vector を独立 KAT の代替としない。
- 今回の統合は **C ABI / Nim のみ**。WASM、Browser Worker、WASI、
  ICP/PocketIC、cross-runtime、fresh consumer、archive isolation の検証は
  行っていない。
- revision 1 の proof / VK / circuit / key を revision 2 へ転用しない。
- `RCCIRB2` の wire format は experimental であり、外部監査・cross-runtime
  検証前の freeze を行わない。

---

## 7. 残課題

1. v2 C ABI を含む archive を配布する場合の feature 名・bundle 手順の整理
   （現状は `groth16-bls12381-hash` が必須）。
2. Merkle32 の release p50/p95、peak RSS、proof/setup 時間の計測（H5）。
3. WASM / Browser Worker / WASI / ICP の同一 circuit/PK/VK 検証（H4）。
4. 第三者 KAT、audit mapping、ceremony / key provenance（Gate D）。
5. verify-only archive に v2 prover symbol が入らないことの fresh consumer
   検証。
