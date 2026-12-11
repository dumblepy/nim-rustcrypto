# Groth16 / BLS12-381 prover と circuit IR `RCCIRB1`（experimental, opt-in）

> **2026-12-11 開発方針:** 現行 RCCIRB1 revision 1 は hash-free。本文の unsupported は現行 API の状態。新 revision/capability の experimental 開発は [ADR-0115](adr/ADR-0115-bls12381-hash-profile-review.md) に従い着手可能。旧承認待ちは履歴。production 未承認。


Module: `rustcrypto/algorithm/groth16_bls12381_prover`
（marker types `Groth16Bls12381Prover` / `Groth16Bls12381Circuit`）

> **Development single-party setup only.** ここで生成する PK / VK は本番
> ceremony の成果物ではない。参加者・transcript・key provenance を持たない。
> production / 実資産用途には使用しない。独立監査は未実施。

verifier 側は [groth16-bls12381.md](groth16-bls12381.md)、設計判断と未了 gate は
[ADR-0110](adr/ADR-0110-groth16-bls12381.md) を参照する。

## Opt-in と配布

- Cargo feature: `groth16-bls12381-prover`（`groth16-bls12381` を含意）
- revision-2 hash prover: `groth16-bls12381-hash`（prover feature を含意し、
  `RCCIRB2` の Poseidon / Merkle32 opcode と v2 setup/prove C ABI を追加）
- archive ID: `groth16_bls12381_prover`（verifier archive に additive。v2 roots も
  同じ prover archive が所有する）
- prover consumer は verifier archive `groth16_bls12381` と prover archive
  `groth16_bls12381_prover` の closure をリンクする。verify-only consumer は
  verifier archive だけを使い、prover module を import しない。
- 既定の `full` / 標準 release bundle には含まれない。
- Nim は `-d:rustcryptoGroth16Bls12381` に加えて
  `-d:rustcryptoGroth16Bls12381Prover`（v1）または
  `-d:rustcryptoGroth16Bls12381ProverV2`（v2）を指定する。v2 は
  `groth16-bls12381-hash` でビルドした archive を要求する。
  現状 umbrella は `not defined(wasm32)` のときだけ prover module を export する。
- system link flag は `-lm`。

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381-prover"
python3 tools/build_archives.py --target linux-x86_64 --profile release
```

v2 を含む bundle は `full,groth16-bls12381-hash` でビルドする。v2 は
experimental であり、proof/VK は v1 envelope を共有するが circuit/key は
`RCCIRB2`/`RCG16B2K` で分離される。

（コマンド例。本ブランチでは未実行。標準 bundle と同居させる場合だけ
`full,groth16-bls12381-prover` を明示する。）

## Nim の使用例

```nim
import std/strutils
import rustcrypto/algorithm/[groth16_bls12381, groth16_bls12381_prover]

proc fr(n: int): Groth16Bls12381Fr =
  Groth16Bls12381.parseFrHex("00".repeat(31) & toHex(n, 2))

# public[0] = private[0]^2 を拘束する小回路。
var circuit = Groth16Bls12381Prover.circuit(publicCount = 1, privateCount = 1)
let secret = circuit.privateInput(0)
let squared = circuit.mul(secret, secret)
circuit.enforceEqual(squared, circuit.publicInput(0))

# 開発用 single-party setup。本番では承認済み回路と鍵配布を使う。
let keys = Groth16Bls12381Prover.setup(circuit)

let proof = Groth16Bls12381Prover.prove(
  circuit, keys.provingKey, [fr(9)], [fr(3)])

doAssert proof.len == Groth16Bls12381ProofV1Len
doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
```

`prove` は witness を検査し、成立しない witness を `ValueError` にする。
`clearWitness(witness)` は呼び出し元が所有する配列を volatile write で消去する。

## Circuit IR `RCCIRB1`

legacy BN254 の `RCCIR01` とは互換でない。すべて big-endian。

### Layout

```text
magic            8   "RCCIRB1\0"
public count     u32
private count    u32
operation count  u32
operations       operation count 個
```

operation:

```text
tag              u8
aux              u8
argument count   u8   (0..=3)
arguments        u32 * argument count
constant         32   (tag 0 のときだけ)
```

slot 順は **public → private → operation の結果**。operation は自分より前の
slot だけを参照できる。前方参照、未知 tag、引数数不一致、非 canonical 定数、
trailing bytes を拒否する。

### Operations（revision 1）

| tag | 名前 | 引数 | aux | 意味 | cost |
|---:|---|---|---|---|---:|
| 0 | constant | 0 | 0 | canonical 32-byte BE `Fr` を追加 | 1 |
| 1 | add | 2 | 0 | `a + b` の結果を新しい slot に拘束 | 2 |
| 2 | mul | 2 | 0 | `a * b` | 2 |
| 3 | equal | 2 | 0 | `a == b` を拘束。左辺と等しい新しい slot を追加 | 2 |
| 5 | range | 1 | `1..=128` | `value < 2^bits` を拘束 | 768 |
| 6 | select | 3 | 0 | `selector, yes, no`。selector を 0/1 に拘束し `selector ? yes : no` | 6 |
| 4 | poseidon | — | — | **未対応**（`UNSUPPORTED_PROFILE` 27） | — |

`boundedSum(values, bits)` は opcode ではなく、各値と各 running sum に
`range` を適用する builder の合成である。field wraparound で relation を
満たさないよう、summand と running sum の両方を拘束する。

### Hash gadget 非対応

revision 1 は hash gadget を持たない。次の API は回路を silently 変更せず、
明示的に `ValueError`（Rust では `UNSUPPORTED_PROFILE` = 27）を返す。

- `poseidon(inputs)` — BN254 Poseidon parameter を BLS12-381 `Fr` に流用しない。
- `merkleRoot(leaf, siblings, directions)`
- `prf(domain, secret, context)`

hash を含む statement は、共有 field/hash 契約（#123）の承認後、新しい gadget
revision と circuit IR version で追加する。既存 BN254 の Poseidon / Merkle
parameter を暗黙に再利用しない。

#123 は BLS12-381 `Fr` の hash profile（HP-5）を unsupported としたため、#124 は
**blocked / 条件付き不採用** であり、hash-dependent gadget は追加していない。判断は
[ADR-0113](adr/ADR-0113-bls12381-hash-gadget-blocked.md)、evidence は
[engineering/bls12381-hash-gadget-evidence.md](engineering/bls12381-hash-gadget-evidence.md)
を参照する。revision 1 は hash-free のまま維持し、tag 4 / `merkleRoot` / `prf` は
引き続き fail closed（`UNSUPPORTED_PROFILE` = 27 / `ValueError`）であり、BN254
parameter への fallback は行わない。hash 対応を主張しない。

### Limits

| 項目 | 上限 |
|---|---:|
| public inputs | `1..=256` |
| private inputs | `0..=256` |
| operations（nodes） | `1024` |
| 生成する constraints（cost 合計） | `32768` |
| canonical circuit bytes | `64 KiB` |
| PK bytes | `16 MiB` |
| verifier の public inputs | `<= 4095`（`ic_count - 1`） |

limits は構築時と decode 時の両方で検査する。入力値によって制約数・回路を
変えない。resource limit 違反は `INVALID_CIRCUIT_DATA`（25）として扱う。

### Circuit digest

```text
circuit_digest = SHA-256("RCG16B1-CIRC-v1\0" || canonical RCCIRB1 bytes)
```

digest は field と gadget revision に束縛される。PK は circuit digest と
circuit bytes の一致を検査し、verifier は proof の circuit digest を VK の
circuit digest と照合する。外部 Circom artifacts は再コンパイル・再 setup・
再証明が必要であり、暗黙の互換を主張しない。

## Setup / prove

### Nim API

| API | 内容 |
|---|---|
| `Groth16Bls12381Prover.circuit(publicCount, privateCount)` | 回路 builder を作る |
| `circuit.publicInput(index)` / `privateInput(index)` | slot 参照 |
| `circuit.constant(value)` / `add` / `mul` / `enforceEqual` | 基本演算 |
| `circuit.enforceRange(value, bits)` | `bits` は `1..=128` |
| `circuit.select(selector, yes, no)` / `boundedSum(values, bits)` | 合成 gadget |
| `circuit.toBytes()` | canonical `RCCIRB1` bytes |
| `Groth16Bls12381Prover.setup(circuit)` | 開発用 single-party setup。`provingKey` / `verifyingKey` を返す |
| `Groth16Bls12381Prover.prove(circuit, pk, publicInputs, witness)` | 276-byte proof envelope を返す（互換・毎回 checked decode） |
| `Groth16Bls12381Prover.prepare(circuit, pk)` | PK を一度だけ checked decode し、回路に束縛した不透明 handle を返す |
| `Groth16Bls12381Prover.prove(prepared, publicInputs, witness)` | prepared handle で証明する。回路は handle 固定 |
| `Groth16Bls12381Prover.release(prepared)` | handle を解放する。stale handle は `ValueError` |
| `Groth16Bls12381Prover.clearWitness(witness)` | caller-owned witness 配列を消去 |

### C ABI

```c
typedef int (*Groth16Bls12381RandomCallback)(uint8_t *out, size_t len);

int rustcrypto_groth16_bls12381_setup(
    const uint8_t *circuit, size_t circuit_len,
    Groth16Bls12381RandomCallback random,
    uint8_t *key, size_t key_cap, size_t *key_len,
    uint8_t *vk, size_t vk_cap, size_t *vk_len);

int rustcrypto_groth16_bls12381_prove(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    Groth16Bls12381RandomCallback random,
    uint8_t *output, size_t output_len);

int rustcrypto_groth16_bls12381_key_prepare(
    const uint8_t *circuit, size_t circuit_len,
    const uint8_t *key, size_t key_len,
    uint64_t *out_handle);

int rustcrypto_groth16_bls12381_key_release(uint64_t handle);

int rustcrypto_groth16_bls12381_prove_prepared(
    uint64_t handle,
    const uint8_t *public_inputs, size_t public_len,
    const uint8_t *witness, size_t witness_len,
    Groth16Bls12381RandomCallback random,
    uint8_t *output, size_t output_len);
```

- `setup` は caller-owned buffer に PK / VK を書き、必要長を `key_len` /
  `vk_len` に書き戻す。buffer が不足する場合は `OUTPUT_TOO_SHORT`（2）を返し、
  呼び出し元は新しい setup で再試行する。
- `prove` は成功時だけ 276-byte proof を書く。失敗時に部分 proof を残さない。
- `key_prepare` は PK を一度だけ checked decode し、回路 digest と束縛した
  process-local handle を返す。live handle は最大 8。`key_release` 後の
  handle や未知の handle は `INVALID_PARAMETER`（15）。`prove_prepared` は
  handle の回路を使うため、呼び出し元が別 circuit を混在できない。
- prepared handle は wire artifact ではなく、プロセス境界を越えない。
- `random` callback は要求された全 byte を埋め、成功で `0` を返す。OS
  `getrandom` / Web Crypto を使う。固定 seed・時刻・`Math.random` への
  fallback は禁止。callback 不在 / 失敗は `RANDOM_FAILED`（19）。
- すべての buffer は caller-owned で、重複しない有効な領域でなければならない。

### `RCG16B1K` proving key envelope

```text
magic               8   "RCG16B1K"
codec version       u32 1
profile id          u32 1
circuit digest      32
circuit length      u32
circuit bytes       canonical RCCIRB1
alpha_g1            48
beta_g2             96
gamma_g2            96
delta_g2            96
ic count            u32
ic[]                48 each
beta_g1             48
delta_g1            48
a_query             u32 count + 48 each
b_g1_query          u32 count + 48 each
b_g2_query          u32 count + 96 each
h_query             u32 count + 48 each
l_query             u32 count + 48 each
```

PK parser は magic / version / profile、circuit digest と circuit bytes の一致、
件数上限、長さ、trailing bytes 不在を検査する。point は arkworks checked
compressed で decode する。PK を承認済み鍵として扱わない。

## Witness zeroization の限界

実装が行うこと:

- Rust 側 `Assigned` の private witness `Vec` を drop 時に `zeroize` する。
- constraint system の witness assignment を `WipeAssignment` で消去する。
- Nim の `prove` は一時的な witness bytes を呼び出し後に volatile write で消去する。
- `clearWitness` は caller-owned 配列を volatile write で消去する。

保証しないこと:

- 呼び出し元が別に作った witness のコピー、`seq` の再確保前の旧領域、GC、
  allocator の再利用、OS の swap / crash dump / core dump。
- JIT / wasm runtime / browser engine 内部のコピー。
- ログ、benchmark、fixture、provenance へ書き出された値（そもそも禁止）。
- 異常終了・panic 時にプロセスが即座に終了する場合のメモリ残存。

secret を扱う consumer は、呼び出し直後に `clearWitness` を実行し、自身の
コピーも最小化・消去する責任を持つ。

## Test と fixture

committed fixture: `tests/fixtures/groth16_bls12381_v1.hex`

- 内容: `PROFILE`、`SETUP`、`CIRCUIT`、`VK`、`PROOF`、`INPUTS`。witness は
  fixture に保存しない（test-only の値は test/example 内で生成する）。
- `SETUP=development-fixed-seed-NOT-PRODUCTION`。固定 seed の開発用であり、
  本番鍵・ceremony transcript ではない。
- circuit は `public[0] = private[0]^2`、public `9` の小回路。test-only witness は
  `3` だが、fixture / provenance には書き出さない。
- この fixture は回帰用であり、security / performance の証拠ではない。

native 単一 machine の開発用測定（fixed seed、hardware NOT RECORDED）では、
1 public + 4 private の range-u64 value conservation synthetic circuit で
旧 bytes API の `prove` は p95 10,042 ms、prepared-key API は
`prepare` cold 3,307 ms + warm `prove` p50 389 ms / p95 478 ms、`verify`
p95 8.60 ms であった。desktop warm p95 `<= 5 s` は prepared-key API で
**MET**、旧 bytes API では **EXCEEDED**。測定は production の性能承認ではない。詳細・
再現コマンド・NOT MEASURED は
[benchmark doc](engineering/groth16-bls12381-benchmark.md) を参照する。

```sh
# Rust unit tests（2026-12-09 に PASS）
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features --features groth16-bls12381 --lib groth16_bls12381
cargo test --locked --no-default-features --features groth16-bls12381-prover --lib groth16_bls12381

# fixture 再生成（test-only。CI pass ではない）
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover --example groth16_bls12381_fixture -- \
  ../tests/fixtures/groth16_bls12381_v1.hex

# Nim（feature 有効の archive bundle を用意した後。2026-12-09 に PASS）
cd /application
nim c -r tests/algorithm/test_groth16_bls12381_prover.nim

# wasm / WASI / ICP / browser の smoke（2026-12-09 に PASS。optional 依存が
# 無い場合は NOT MEASURED として記録する）
bash ci/test_groth16_bls12381_web.sh

# native の setup/prove/verify 計測（2026-12-09 に 1 回実行。開発用 fixed seed）
bash ci/bench_groth16_bls12381.sh /tmp/opencode/groth16-bls12381-bench.json 20
```

現状:

| 項目 | status |
|---|---|
| Rust unit test | **PASS**（verifier-only / prover / full+prover cross-reject） |
| Nim verifier / prover test | **PASS** |
| native setup/prove/verify benchmark | **MEASURED**（単一 machine、fixed seed、hardware NOT RECORDED。[benchmark doc](engineering/groth16-bls12381-benchmark.md)） |
| browser / wasm prover | **PASS**（dedicated wasm adapter、single-thread Worker。umbrella は non-wasm のみ export） |
| 本番 ceremony / 承認済み鍵 | **NONE** |
| 独立監査 | **NONE** |

## 関連

- [ADR-0110: Groth16/BLS12-381 experimental profile](adr/ADR-0110-groth16-bls12381.md)
- [ADR-0113: BLS12-381 hash gadget blocked（#124）](adr/ADR-0113-bls12381-hash-gadget-blocked.md)
- [hash gadget evidence（#124）](engineering/bls12381-hash-gadget-evidence.md)
- [Groth16/BLS12-381 verifier](groth16-bls12381.md)
- [legacy Groth16/BN254 prover（deprecated）](groth16-prover.md)
- [dependencies / licenses / targets](zkp-dependencies.md)
- [native development benchmark](engineering/groth16-bls12381-benchmark.md)
- [release artifacts](release-artifacts.md)
