# ADR 0095: Single Bulletproofs R1CS profile for u128 composite circuits

状態: **Experimental（本番採用不可）**

日付: 2026-11-29

関連: `docs/bulletproofs-r1cs.md`、`docs/engineering/benchmarks-bulletproofs-r1cs.md`、
`docs/zkp-dependencies.md`、Branch 95 ルール、#79 / #80

## Decision

旧 BPC1 circuit artifact / BPPF v1 proof envelope / v1 transcript を廃止し、
u32 index と Linear/Multiply 制約を区別する**単一の** Bulletproofs R1CS
profile に置き換える。世代別の製品名・API・feature flag・artifact 配布経路は
設けない。旧 wire の読み取り・変換・fallback・互換 wrapper は提供しない。

- 暗号バックエンドは `zkcrypto/bulletproofs`
  `04bce4e66013ff857ed462fd4206210544101461`（5.0.1）の one-phase R1CS、
  Ristretto255、Merlin のまま維持する。上流プロトコルの fork は行わない。
- `bulletproofs-r1cs-poc` / `bulletproofs-r1cs-web-poc` は実験機能の opt-in
  feature として維持する。世代名ではなく実験ゲートである。
- 既存の Groth16 / PLONK / Halo2 / Plonky2 / Plonky3 の API・wire・fixture は
  変更しない。
- ライブラリはアプリケーション非依存のままとする。token / ledger /
  deposit / transfer / withdraw / チェーン固有 custody は実装しない。

## Context

#79 の v1 は u16 count、`A * B = C` の row のみ、`MAX_ROWS = 512` であった。
線形等式も乗算ゲートに変換され、未コミット witness は 2 個ずつ追加ゲートを
消費した。4 個の独立 128-bit range は boolean 制約だけで 512 rows に達し、
保存等式や membership を同じ証明へ追加できなかった。u128 の範囲そのものは
スカラー体上で表現可能であり、問題は整数型ではなく capacity・artifact
encoding・constraint compiler・FFI・resource policy であった。

## Artifact format

Circuit artifact:

```text
magic "BPR1C" | revision u16LE (=2) | public u32LE | witness u32LE |
committed u32LE | constraintCount u32LE |
constraint*
constraint = 0x00 || LC                        // LC = 0
           | 0x01 || LC(A) || LC(B) || LC(C)   // A * B = C
LC = u32LE termCount || (u32LE variableIndex || 32-byte canonical scalar)*
```

- variable 0 は定数 1。1..=public が公開入力、続いて witness。
- 先頭 `committed` 個の witness を Pedersen commitment に結合する。
- term は index 昇順・重複なし・係数非ゼロ・canonical scalar。trailing bytes は拒否。
- SHA-256(完全な canonical artifact bytes) を circuit ID とする。
- 空 LC は 0 を表す。compiler は同一 index の係数を加算し、ゼロ係数を除去する
  sparse LC 正規化を行う。

Proof envelope:

```text
magic "BPR1P" | revision u16LE (=2) | circuitId[32] |
committedCount u32LE | proofBodyLength u32LE | proofBody | commitments
```

header は 47 bytes。proof body は上流 one-phase `R1CSProof::to_bytes()` を
維持し、先頭 byte 0、長さ `1 + 32 * (13 + 2 * log2(paddedGates))`。
`paddedGates` は実際のゲート数の next power of two。旧 BPC1 / BPPF v1 は
unknown format として controlled error で拒否する。

## Compiler

- `Multiply(A,B,C)` は 1 乗算ゲート。
- `Linear(LC)` は乗算ゲートを消費しない。上流の `constrain` が z の累乗で
  線形制約を束ねる。
- 未コミット witness の割当は `ceil((witness - committed) / 2)` ゲート。
  これは上流 `allocate` の 2 変数/ゲートという実際の allocation と一致する。
- `actualGates = multiplyConstraints + ceil((witness - committed)/2)`。
  0 の場合は上流 product argument を空にしないため semantic no-op の
  `1 * 1` ゲートを 1 個だけ追加する。
- `paddedGates = next_power_of_two(actualGates)`。
  `proofBodyLength`、generator prefix、`required_proof_len` はこの値から算出する。
- multiply gate の terminal を任意の未コミット witness の置き場として再利用する方式は、
  その値が実際に別の制約の積である場合にしか意味論を保存できない。汎用 artifact の
  変数とゲートの対応を暗黙に変えるため採用せず、witness allocation は上流の実際の
  2 変数/ゲート成本と一致させる。
- 旧 compiler の `rows + ceil((witness - committed)/2)` を baseline として
  比較する。線形制約の削減分だけ実際のゲート数が減る。

## Transcript and generators

- Merlin 初期 label: `bulletproofs-r1cs-ristretto255`（世代 suffix なし）。
- `proof-system-version = 2`。
- `circuit-id`、`generator-profile-hash`、`application-context`、
  順序付き `public-inputs`、`commitment-count`、順序付き `V` を結合する。
- generator manifest は
  `zkcrypto-bulletproofs-5.0.1/ristretto255/pedersen-default/gens-sha3-chain/max-65536/parties-1`
  の SHA-256。上流の公開決定的導出を維持し、実際に必要な `n` の prefix のみ生成する。
  generator cache は実装しない。呼び出しごとに決定的に導出し、共有可変状態・
  秘密保持・容量管理のリスクを避ける。parse 済み回路は呼び出し側が保持する。
- 固定 seed / 予測可能乱数 / 独自 transcript randomization への置換は行わない。
  上流 Verifier は内部検証式の合成に `thread_rng` を使うため、実行環境に
  CSPRNG が必要である。

## Resource policy

| 項目 | 上限 |
|---|---:|
| public inputs | 128 |
| witness | 65,536 |
| committed witness | 64 |
| constraints | 65,536 |
| actual gates | 65,536 |
| padded generator capacity | 65,536 |
| circuit bytes | 32 MiB |
| total LC terms | 800,000 |
| per LC terms | min(1 + public + witness, 65,536) |
| context | 1,024 bytes |
| proof body | 1,441 bytes |
| proof envelope | 3,536 bytes |

parser は allocation 前に header・checked arithmetic・残り bytes・累積 terms・
ゲート数・padded capacity を検査する。巨大 count は 1 term 36 bytes / 1
constraint 5 bytes の最小長を先に照合し、`Vec::with_capacity` の前に拒否する。
malformed / truncated / oversized / duplicate / unsorted / noncanonical /
unknown revision / trailing bytes は fail closed。trusted circuit のロード時に
検査し、非信頼 proof に circuit を選ばせない。

## C ABI / Nim / WASM

- C ABI: `inspect`, `required_proof_len`, `prove`, `verify`,
  `verify_with_commitments`, `validate`。旧 symbol との二重提供はしない。
  出力は caller-owned、長さは `size_t`、status は `int32_t`。失敗時に出力を
  部分書込しない。panic は境界で捕捉する。
- inspect は 91-byte canonical blob（`BPR1I` + revision + circuit ID +
  13 x u32LE）。Nim / WASM も同じ blob を共有する。
- Nim は `BulletproofsR1cs` marker type + type-first API を維持し、
  `maxWitness = 1024` などの旧固定値を削除する。`prove` の出力容量は
  `requiredProofLen` から取得する。
- Browser は wasm-bindgen export と Worker で同じ artifact/proof wire を使い、
  `Uint8Array` / bigint 変換、CSPRNG、best-effort zeroization を維持する。

## Measurements

`docs/engineering/benchmarks-bulletproofs-r1cs.md` に 2026-11-29 の実測を記録する。

- composite: 649 constraints / 577 multiply / 899 actual gates / padded 1024 /
  proof body 1,057 / envelope 1,264 / payload 1,360 bytes。old `MAX_ROWS = 512` を超える。
- capacity 2^11 → 2^16: prove 667 ms → 19,651 ms、verify 100 ms → 3,391 ms、
  peak RSS 11 MiB → 297 MiB。proof envelope は 1,200 → 1,520 bytes。
  generator 導出だけで 2^16 では約 1.9 秒。
- Node / Chromium Worker / WASI は composite を cross-verify した。
- ICP は `not_run`。PocketIC / 実 canister の RNG・命令数・memory を測っていない。

## Consequences

- 4 個の u128 range、保存等式、32-level synthetic membership、ownership を
  単一 R1CS に含められる。旧 `MAX_ROWS = 512` では不可能だった構成を
  fixture で検証する。
- 線形制約の多い range / sum 回路は旧 compiler よりゲート数が減る。
- 検証コストは依然として乗算ゲート数にほぼ線形であり、proof が小さいことだけを
  採用理由にしない。
- ICP canister は本 ADR では未達。PocketIC / 実 canister の RNG・命令数・
  memory を測定していないため、ICP 対応を完了扱いにしない。
- 独立監査・上流保守・RNG 条件が成立するまで production-ready としない。

## Not done

- 固定ハッシュを選定した Merkle membership gadget（本 ADR の membership は
  synthetic であり、暗号学的 hash ではない）。
- 実 local ICP canister での検証と `ic0_performance_counter` / instructions /
  cycles / memory の実測。
- 独立セキュリティレビュー、本番 release gate。
