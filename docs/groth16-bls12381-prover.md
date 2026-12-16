# Groth16 / BLS12-381 prover と circuit IR `RCCIRB2`（experimental, opt-in）

> **v2-only 契約（2026-12-11 V2-CUTOVER）:** `groth16_bls12381` の正規実装は
> `RCCIRB2` circuit、`RCG16B2K` proving key、`RCG16B2P` proof、`RCG16B2V` VK である。
> revision 1（`RCCIRB1` / `RCG16B1K` / `RCG16B1P` / `RCG16B1V`）は廃止し、
> すべての入口で fail closed に拒否する。互換 alias / shim / fallback / 自動変換はない。
> 設計判断は [ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md)、
> 移行・再生成・未完了は [v2 cutover](engineering/v2-cutover.md) を参照する。

> **旧 consumer への破壊的変更:** 再ビルド、v2 circuit からの fresh setup
> （新しい PK / VK）、全 statement の再証明、circuit / VK / manifest / fixture の
> 再 pin が必須である。旧 `RCCIRB1` circuit、`RCG16B1K` PK、`RCG16B1P` proof、
> `RCG16B1V` VK は使用できない。prepared-key API は削除された。

Module: `rustcrypto/algorithm/groth16_bls12381_prover`
（marker types `Groth16Bls12381Prover` / `Groth16Bls12381Circuit` /
`Groth16Bls12381Wire` / `Groth16Bls12381KeyPair`）

> **実装同期の状態（2026-12-11 スナップショット）:** Rust 実装、C header、
> archives、CI は v2 名へ更新されている（build / test は未検証）。Nim wrapper、
> fixture、verifier 公開 doc は未同期の箇所が残る。実行結果と残作業は
> [v2 cutover](engineering/v2-cutover.md) を参照する。

> **Development single-party setup only.** ここで生成する PK / VK は本番
> ceremony の成果物ではない。参加者・transcript・key provenance を持たない。
> production / 実資産用途には使用しない。独立監査は未実施。

verifier 側は [groth16-bls12381.md](groth16-bls12381.md)、設計判断と未了 gate は
[ADR-0110](adr/ADR-0110-groth16-bls12381.md) と
[ADR-0118](adr/ADR-0118-groth16-bls12381-v2-cutover.md) を参照する。

## Opt-in と配布

- Cargo feature: `groth16-bls12381-prover`（`groth16-bls12381` を含意）。
  v2 の setup / prove / verify と Poseidon / Merkle32 gadget を提供する。
- verify-only feature: `groth16-bls12381`。prover / R1CS frontend / hash gadget を
  リンクしない。
- 削除された feature: `groth16-bls12381-hash`。v2 prover は
  `groth16-bls12381-prover` に集約された。
- archive ID: `groth16_bls12381_prover`（`groth16_bls12381` verifier archive に
  additive）。prover consumer は両方の closure をリンクする。verify-only consumer は
  verifier archive だけを使い、prover module を import しない。
- 既定の `full` / 標準 release bundle には含まれない。
- Nim は `-d:rustcryptoGroth16Bls12381` に加えて
  `-d:rustcryptoGroth16Bls12381Prover` を指定する。`...ProverV2` define は削除された。
  umbrella は `not defined(wasm32) or defined(rustcryptoWasi)` のときだけ prover module を
  export する。`wasm32-unknown-unknown` は CSPRNG 不在のため fail closed（Bare Unsupported）。
- system link flag は `-lm`。

```sh
cd /application/rustcrypto-ffi
cargo build --locked --release --lib --no-default-features \
  --features "minimal,groth16-bls12381-prover"
python3 tools/build_archives.py --target linux-x86_64 --profile release
```

（コマンド例。v2-only 統合後の実行結果は [v2 cutover](engineering/v2-cutover.md) に
記録する。本稿執筆時点は NOT MEASURED。）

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

var witness = [fr(3)]

let proof = Groth16Bls12381Prover.prove(
  circuit, keys.provingKey, [fr(9)], witness)

doAssert proof.len == 276
Groth16Bls12381Prover.clearWitness(witness)  # caller-owned の一時 witness
doAssert Groth16Bls12381.verify(keys.verifyingKey, proof, [fr(9)])
```

`prove` は witness を検査し、成立しない witness を `ValueError` にする。
`clearWitness(T, witness)` は呼び出し元が所有する配列を volatile write で消去する
（実際の呼び出しは UFCS で `Groth16Bls12381Prover.clearWitness(witness)`）。

## Circuit IR `RCCIRB2`

legacy BN254 の `RCCIR01` とも revision 1 の `RCCIRB1` とも互換でない。
すべて big-endian。

### Layout

```text
magic            8   "RCCIRB2\0"
public count     u32
private count    u32
operation count  u32
operations       operation count 個
```

operation:

```text
tag              u8
aux              u8
argument count   u16            (tag ごとの固定値。merkle32 は 65)
arguments        u32 * argument count
constant         32             (tag 0 のときだけ)
```

slot 順は **public → private → operation の結果**。operation は自分より前の
slot だけを参照できる。前方参照、未知 tag、引数数不一致、未知 aux、非 canonical
定数、trailing bytes を拒否する。revision 1 の `argument count u8` は使わない。

### Operations（revision 2）

| tag | 名前 | 引数 | aux | 意味 | cost |
|---:|---|---|---|---|---:|
| 0 | constant | 0 | 0 | canonical 32-byte BE `Fr` を追加 | 1 |
| 1 | add | 2 | 0 | `a + b` の結果を新しい slot に拘束 | 2 |
| 2 | mul | 2 | 0 | `a * b` | 2 |
| 3 | equal | 2 | 0 | `a == b` を拘束。左辺と等しい新しい slot を追加 | 2 |
| 5 | range | 1 | `1..=128` | `value < 2^bits` を拘束 | 768 |
| 6 | select | 3 | 0 | `selector, yes, no`。selector を 0/1 に拘束し `selector ? yes : no` | 6 |
| 7 | poseidon | 2 | 1 | pinned profile の Poseidon（2 入力固定） | 234 |
| 8 | merkle32 | 65 | 1 | leaf + 32 sibling + 32 direction の Merkle root | 7584 |
| 9 | prf | 3 | 1 | Poseidon keyed sponge PRF（secret capacity）| 237（実測 237）|

`boundedSum(values, bits)` は opcode ではなく、各値と各 running sum に `range` を
適用する builder の合成である。field wraparound で relation を満たさないよう、
summand と running sum の両方を拘束する。失敗時は回路を rollback する。

### Hash gadget（Poseidon / Merkle32 / PRF）

revision 2 は hash capability を持つ。

- `poseidon(a, b)` — pinned profile（Neptune / Filecoin Poseidon、BLS12-381 `Fr`、
  width 3、arity 2、`R_F=8`、`R_P=55`、S-box `x^5`、domain tag 3）の 2 入力
  Poseidon。234 constraints。入出力は拘束済み `Wire` で返し、caller が
  `enforceEqual` で public input に結び付ける。
- `merkleRoot32(leaf, siblings, directions)` — 固定 depth 32。`directions[i] == 0`
  は current が左、`1` は右。level 0 が leaf 隣接。direction は R1CS 上で
  boolean に拘束する。7584 constraints（237/level + 32 booleanity）。
- `prf(domain, key, context)` — experimental opcode 9。pinned Poseidon permutation
  による keyed sponge（secret capacity、rate 2 / capacity 1）。
  `state = [key + CAP_TAG, domain, context]`、`state = P(state)`、output `state[1]`
  の単一 `Fr`（typed `PrfDigest`）。builder estimate と実測はいずれも **237
  constraints**（`(R_F*t + R_P)*t`、lane 0 が key 依存のため folding なし）。
  T07/T08 PASS、T10 は estimated 21,808 / actual 21,212 の単一 proof（<= 32,768）。
  詳細は [ADR-0119](adr/ADR-0119-h3-poseidon-keyed-sponge-prf.md) と
  [h3-poseidon-prf.md](engineering/h3-poseidon-prf.md)。
- `aux` は pinned profile selector `1` のみ。round 数・定数・profile を witness /
  proof から選ばせない。未知 profile / 異なる selector の混在は
  `UNSUPPORTED_PROFILE`（27）。
- native と circuit は同じ profile を使い、fixture の期待 root は独立 native
  実装から計算する。

**実装状態（PRF）: IMPLEMENTED（experimental）。** opcode 9 と PRF gadget は
Rust builder/parser/synthesis と canonical C ABI に統合済みで、T07/T08 PASS、
T10 は単一 proof で estimated 21,808 / actual 21,212（core 実測）。Nim builder に
`prf(domain, key, context)` がある。PRF T10 fixture の Node WASM / Chromium 158
Worker / WASI / PocketIC の PASS 記録（Node prove 72,404 ms、PocketIC 326,844,556
instructions、browser linear memory 89,325,568 B）は **historical / superseded
（ADR-0126）** であり、現在のテスト実行経路・継続保証ではない。Wasmer/WASI は
Browser / Web Crypto / ICP host API の実行を保証しない。p50/p95 分布・mobile/desktop
実機・mainnet ICP・第三者 KAT・外部監査は **NOT MEASURED / NONE**。単一 Fr 出力は
約 `2^-127.5` で strict 128-bit ではない。HMAC-SHA-256 は比較 evidence のみで
統合しない。32,768 constraints cap は不変。

### Limits

| 項目 | 上限 |
|---|---:|
| public inputs | `1..=256` |
| private inputs | `0..=256` |
| operations（nodes） | `1024` |
| 生成する constraints（cost 合計） | `32768` |
| canonical circuit bytes | `64 KiB` |
| PK bytes | `16 MiB` |
| range bits | `1..=128` |
| Merkle depth | `32` 固定 |
| verifier の public inputs | `<= 4095`（`ic_count - 1`） |

limits は構築時、decode 時、synthesis 中、synthesis 後のすべてで検査する。
入力値によって制約数・回路を変えない。Merkle32 は 1 op 7584 constraints のため
1 回路あたり最大 4 op。上限違反は `INVALID_CIRCUIT_DATA`（25）または
`RESOURCE_LIMIT`（28）として fail closed にする。

### Circuit digest

```text
digest = SHA-256(
    "RCG16B2-CIRC-v1-neptune-filecoin-poseidon13\0"
    || hash profile id (u32 BE)
    || hash profile revision (u32 BE)
    || canonical RCCIRB2 bytes)
```

digest は field と hash profile / gadget revision に束縛される。PK は circuit
digest と circuit bytes の一致を検査し、verifier は proof の circuit digest を
VK の circuit digest と照合する。revision 1 の `RCG16B1-CIRC-v1\0` とは domain が
異なるため、v1/v2 の digest は構造的に交差しない。外部 Circom artifacts は
再コンパイル・再 setup・再証明が必要であり、暗黙の互換を主張しない。

## Setup / prove

### Nim API

| API | 内容 |
|---|---|
| `Groth16Bls12381Prover.circuit(publicCount, privateCount)` | 回路 builder を作る |
| `circuit.publicInput(index)` / `privateInput(index)` | slot 参照（`Groth16Bls12381Wire`） |
| `circuit.constant(value)` / `add` / `mul` / `enforceEqual` | 基本演算 |
| `circuit.enforceRange(value, bits)` | `bits` は `1..=128` |
| `circuit.select(selector, yes, no)` / `boundedSum(values, bits)` | 合成 gadget |
| `circuit.poseidon(a, b)` | 2 入力 Poseidon |
| `circuit.merkleRoot32(leaf, siblings, directions)` | 固定 depth 32 の Merkle root |
| `circuit.prf(domain, key, context)` | experimental H3 keyed sponge PRF（opcode 9） |
| `circuit.toBytes()` | canonical `RCCIRB2` bytes |
| `circuit.estimatedConstraints()` / `operationCount()` | builder の見積り |
| `Groth16Bls12381Prover.setup(circuit)` | 開発用 single-party setup。`provingKey` / `verifyingKey`（`Groth16Bls12381KeyPair`）を返す |
| `Groth16Bls12381Prover.prove(circuit, pk, publicInputs, witness)` | 276-byte `RCG16B2P` proof を返す |
| `Groth16Bls12381Prover.clearWitness(witness)` | caller-owned witness 配列を消去 |

prepared-key handle（`prepare` / `release` / `prove(prepared, ...)`）は削除された。
`prove` は毎回 PK を checked decode し、circuit digest を照合する。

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
    uint8_t *proof, size_t proof_cap);
```

- version suffix のない既存名が v2 の契約である。`_v2_setup` / `_v2_prove` は
  削除された。旧名を宣言していた consumer は v2 の入出力に更新する。
- `setup` は caller-owned buffer に PK / VK を書き、必要長を `key_len` /
  `vk_len` に書き戻す。buffer が不足する場合は `OUTPUT_TOO_SHORT`（2）を返す。
  呼び出し元は fresh setup で再試行する（同じ乱数出力を再利用しない）。
- `prove` は成功時だけ 276-byte proof を書く。失敗時に部分 proof を残さない。
- `random` callback は要求された全 byte を埋め、成功で `0` を返す。OS
  `getrandom` / Web Crypto を使う。固定 seed・時刻・`Math.random` への
  fallback は禁止。callback 不在 / 失敗は `RANDOM_FAILED`（19）。
- すべての buffer は caller-owned で、重複しない有効な領域でなければならない。
- 削除されたシンボル: `rustcrypto_groth16_bls12381_key_prepare` / `_key_release` /
  `_prove_prepared`。prepared handle は wire artifact ではなく、再利用できない。

### `RCG16B2K` proving key envelope

```text
magic                 8   "RCG16B2K"
key codec version     u32 2
hash profile id       u32
hash profile revision u32
circuit digest        32
circuit length        u32
circuit bytes             canonical RCCIRB2
alpha_g1              48
beta_g2               96
gamma_g2              96
delta_g2              96
ic count              u32
ic[]                  48 each
beta_g1               48
delta_g1              48
a_query               u32 count + 48 each
b_g1_query            u32 count + 48 each
b_g2_query            u32 count + 96 each
h_query               u32 count + 48 each
l_query               u32 count + 48 each
```

PK parser は magic / key codec version / hash profile id・revision、circuit digest と
circuit bytes の一致、件数上限、長さ、trailing bytes 不在を検査する。point は
arkworks checked compressed で decode する。PK を承認済み鍵として扱わない。
`RCG16B1K` PK は `VERSION_MISMATCH` / `INVALID_CIRCUIT_DATA` で拒否する。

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

- v2 cutover 後は v2 envelope で再生成される。ファイル名は履歴名を維持するが、
  内容は `RCCIRB2` / `RCG16B2K` / `RCG16B2P` / `RCG16B2V` である。
- 内容: `PROFILE=groth16-bls12381-rccirb2-rcg16b2`、`SETUP`、`CIRCUIT`、`VK`、
  `PROOF`、`INPUTS`。witness は fixture に保存しない。
- `SETUP=development-fixed-seed-NOT-PRODUCTION`。固定 seed の開発用であり、
  本番鍵・ceremony transcript ではない。
- circuit は `public[0] = private[0]^2`、public `9` の小回路。test-only witness は
  `3` だが、fixture / provenance には書き出さない。
- 旧 v1 fixture と `groth16_bls12381_snarkjs_v1.hex` は拒否試験専用であり、
  正方向の回帰や互換性の根拠にしない。
- この fixture は回帰用であり、security / performance の証拠ではない。

```sh
# Rust tests（v2-only 統合後に実行する。本稿執筆時点は NOT MEASURED）
cd /application/rustcrypto-ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_hash
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_prover
cargo test --locked --no-default-features \
  --features groth16-bls12381-prover --test groth16_bls12381_ffi
cargo test --locked --no-default-features \
  --features groth16-bls12381 --lib groth16_bls12381
```

```sh
# fixture 再生成（test-only。CI pass ではない）
cd /application/rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381-prover --example groth16_bls12381_fixture -- \
  ../tests/fixtures/groth16_bls12381_v1.hex
```

```sh
# Nim（v2 archive bundle を用意した後）
cd /application
nim c -r tests/algorithm/test_groth16_bls12381_prover.nim
nim c -r tests/algorithm/test_groth16_bls12381.nim

# Historical / superseded（ADR-0126）: 旧 gate は現在の wasm / WASI / ICP / browser
# 実行保証ではない。現在の入口は test-platform-runbook.md を参照。
bash ci/test_groth16_bls12381.sh
```

> 現在のテスト基盤では Groth16/BLS12-381 verifier/prover は capability table 上
> Native / WASI とも Supported である。WASI prover は
> `tests/wasi/groth16_bls12381_prover_suite.nim` が 21 tests PASS（entropy は
> native `std/sysrand` / WASI `__wasi_random_get`、`wasm32-unknown-unknown` では
> fail closed）。WASI verifier は `tests/wasi/groth16_bls12381_suite.nim` が
> 15 tests PASS。Bare は prover が `wasm32-unknown-unknown` の CSPRNG 不在により
> Unsupported、verifier が Build-only PASS（455,558 bytes、imports 0、必須 5 symbols、
> forbidden 0、実行しない）である（`docs/engineering/wasi-capability-table.md`）。
> Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。

```sh
# WASI（Wasmer 7.6.0 + WASI SDK 35）
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_prover_suite.nim \
  --features full,groth16-bls12381-prover --profile-label bls-prover \
  --policy any --timeout 600
bash ci/test_wasi.sh --source tests/wasi/groth16_bls12381_suite.nim \
  --features full,groth16-bls12381 --profile-label bls-verifier --policy any
```

現状（v2-only 統合の進捗）:

| 項目 | status |
|---|---|
| v2 契約（ADR-0118） | **DECIDED** |
| Rust / C ABI の v2-only 統合 | **SOURCE UPDATED（未検証）** |
| Nim wrapper の v2-only 統合 | **PENDING**（ワーキングツリー） |
| v2-only 統合後の Rust test | **NOT MEASURED** |
| v2-only 統合後の Nim test | **NOT MEASURED** |
| native setup/prove/verify benchmark（v2-only） | **NOT MEASURED**（旧 prepared-key の数値を流用しない） |
| browser / wasm prover runtime | browser は **NOT MEASURED**（wasm type check のみ）。WASI prover は 21 tests PASS（WASI Supported） |
| ICP / PocketIC verify | **NOT MEASURED** |
| 本番 ceremony / 承認済み鍵 | **NONE** |
| 独立監査 | **NONE** |

過去の additive 実装（v1/v2 並存時）の測定値は
[H1/H2 RCCIRB2](engineering/h1-h2-rccirb2-experimental.md) と
[benchmark](engineering/groth16-bls12381-benchmark.md) に履歴として残る。
v1-only の benchmark と prepared-key の数値は、v2-only 統合後の性能を代表しない。

## 関連

- [ADR-0110: Groth16/BLS12-381 experimental profile](adr/ADR-0110-groth16-bls12381.md)
- [ADR-0118: v2 cutover（v1 廃止）](adr/ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR-0116: Neptune / Filecoin Poseidon の experimental profile](adr/ADR-0116-experimental-hash-profile-selection.md)
- [ADR-0117: H3 HMAC-SHA-256 の constraint cap](adr/ADR-0117-h3-hmac-constraint-cap.md)
- [v2 cutover: 実装・移行・再生成手順](engineering/v2-cutover.md)
- [H1/H2: RCCIRB2 IR / setup-prove](engineering/h1-h2-rccirb2-experimental.md)
- [Groth16/BLS12-381 verifier](groth16-bls12381.md)
- [legacy Groth16/BN254 prover（deprecated）](groth16-prover.md)
- [dependencies / licenses / targets](zkp-dependencies.md)
- [native development benchmark](engineering/groth16-bls12381-benchmark.md)
- [release artifacts](release-artifacts.md)
