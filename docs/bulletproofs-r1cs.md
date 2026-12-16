# Bulletproofs R1CS / Ristretto255

## 採用 ADR

採用対象は experimental な single Bulletproofs R1CS profile。Cargo の
`bulletproofs-r1cs-poc` を明示した開発ビルドで公開する。本番リリースのゲートは
汎用 R1CS の健全性、ゼロ知識性、実装監査、依存保守体制、対象ホストでの性能と
乱数供給の確認。設計判断は
[ADR 0095](adr/ADR-0095-bulletproofs-r1cs.md) に記録する。

| 候補 | 判断 |
| --- | --- |
| zkcrypto/bulletproofs 5.0.0 (MIT) | `yoloproofs` は実験段階。公開版では Dalek 4 の `CtOption` と proof parser が非互換 |
| zkcrypto/bulletproofs 5.0.1 (MIT) | 修正を含む `04bce4e66013ff857ed462fd4206210544101461` を experimental profile に採用。Dalek 4.1.3 と Merlin 3.0.0 を固定 |
| tari_bulletproofs 4.4.1 (MIT) | 汎用 R1CS を持つ。Dalek fork・rand 0.7 系に依存。汎用 R1CS に対する外部監査と WASM 実績を確認できず |
| Tari Bulletproofs+ (BSD-3-Clause) | Quarkslab 監査付きの範囲証明。汎用 R1CS の Prover/Verifier が採用条件 |

暗号プロトコルへのローカルパッチはない。Dalek 4.1.3 は RUSTSEC-2024-0344、
Cargo.lock の rand 0.8.6 は RUSTSEC-2026-0097 の修正版。上流の依存
`clear_on_drop` 0.2.5 にはメンテナンス終了の情報アドバイザリ
RUSTSEC-2026-0283 がある。上流の Verifier は単一証明の内部検証式をまとめる際にも
`thread_rng` を使う。呼び出し API に RNG は不要で、動作環境には
OS/ブラウザの CSPRNG が必要。Verifier の計算量は乗算ゲート数に対し線形で増加する。
範囲証明の測定値を汎用 R1CS に適用する根拠は確認できていない。

- [zkcrypto ソースと実験用機能の注意](https://github.com/zkcrypto/bulletproofs/tree/04bce4e66013ff857ed462fd4206210544101461)
- [R1CS parser 修正](https://github.com/zkcrypto/bulletproofs/pull/23)
- [Tari R1CS fork](https://docs.rs/crate/tari_bulletproofs/4.4.1/source/Cargo.toml.orig)
- [Tari Bulletproofs+ 監査資料](https://github.com/tari-project/bulletproofs-plus/tree/main/docs/quarkslab-audit)
- [Dalek の RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2024-0344.html)
- [clear_on_drop の RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0283.html)
- [rand の RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0097.html)

## 単一プロファイル

`bulletproofs-r1cs-ristretto255` は一相 R1CS。スカラーは Ristretto255 の群位数
ℓ = 2²⁵² + 27742317777372353535851937790883648493 未満の 32 バイト
little-endian。点は 32 バイトの正準 compressed Ristretto。外部コミットメントと
proof に現れる点は、展開でき、かつ identity 以外であることを要求する。公開入力と
witness は順序付きスカラー列で、整数としての意味は回路で決まる。

世代別の製品名・API・feature flag・artifact 配布経路は設けない。旧 BPC1
circuit artifact、BPPF v1 proof envelope、旧 transcript は unknown format として
拒否する。旧形式の変換・読取・fallback・互換 wrapper は存在しない。

u128 の金額は wire の新しい整数型ではなく、整数として解釈する scalar の部分集合で
ある。正規の amount エンコードは 16-byte little-endian u128 を 32-byte canonical
scalar へ zero extend したもの。負値、2¹²⁸ 以上、非正準 scalar、mod ℓ で
正規化された不正金額は gadget で拒否する。Rust は `u128::to_le_bytes()` の 16
bytes、Nim は `uint64` の hi/lo または bytes、JavaScript は `bigint` から同じ
bytes を作る。`Number` で 2⁵³ を超える金額を扱わない。

## 回路フォーマット

回路 artifact は検証アプリが信頼済み設定や組み込みリソースから選び、
`CircuitDefinition::from_bytes` / `BulletproofsR1cs.loadCircuit` に渡す。証明が
提供する circuit ID は一致確認に使う。回路の処理順序はファイル順。

```text
magic "BPR1C" | revision u16LE (=2) | public u32LE | witness u32LE |
committed u32LE | constraintCount u32LE |
constraint = 0x00 || LC                        // LC = 0
           | 0x01 || LC(A) || LC(B) || LC(C)   // A * B = C
LC = u32LE termCount || (u32LE variableIndex || 32-byte canonical scalar)*
```

番号 0 は定数 1、続いて公開入力と witness の順。先頭の指定個数の witness に
Pedersen コミットメントを付ける。term は index 昇順・重複なし・係数非ゼロ・
canonical scalar。空 LC は 0 を表す。回路には 1 個以上の witness と 1 個以上の
制約が必要で、commitment 数は witness 数以下。

SHA-256(完全な canonical artifact bytes) を circuit ID とする。parser は
allocation 前に header、checked arithmetic、残り bytes、累積 terms、ゲート数、
padded capacity を検査する。malformed / truncated / oversized / duplicate /
unsorted / noncanonical / unknown revision / trailing bytes は fail closed。

| 項目 | 上限 |
| --- | ---: |
| 回路バイト数 | 33,554,432 (32 MiB) |
| 公開入力 | 128 |
| witness | 65,536 |
| commitment | 64 |
| 制約数 | 65,536 |
| 実際の乗算ゲート | 65,536 |
| padded generator capacity | 65,536 |
| 全 LC terms | 800,000 |
| 1 LC の terms | min(1 + public + witness, 65,536) |
| application context | 1,024 |
| proof 本体 | 1,441 |
| proof envelope | 3,536 |

これは profile の protocol 上限である。deployment はアプリケーションの
メッセージ・memory・時間制約に合わせて、これより小さい運用上限を設定してよい。
proof や artifact の入力から上限を任意に増やすことはできない。

## Constraint compiler

- `Multiply(A, B, C)` は `A * B = C` の 1 乗算ゲート。
- `Linear(LC)` は `LC = 0` を専用制約として扱い、乗算ゲートを消費しない。
  上流の `constrain` が challenge `z` の累乗で線形制約を束ねる。
- 未コミット witness は上流 `allocate` で 2 個ずつ 1 ゲートを消費する。
- `actualGates = multiplyConstraints + ceil((witness - committed) / 2)`。
  0 の場合は上流 product argument を空にしないため、semantic no-op の
  `1 * 1` ゲートを 1 個だけ追加する。
- `paddedGates = next_power_of_two(actualGates)`。
- 旧 compiler の `rows + ceil((witness - committed) / 2)` を比較 baseline とし、
  線形制約の分だけ実際のゲート数が減る。制約の削除は行わない。

inspect API は circuit ID、revision、counts、linear / multiply 制約数、total terms、
actual / padded gates、proof body / envelope 長、generator bytes、circuit bytes を
返す。

## Gadgets

`examples/support/bulletproofs_fixture.rs` に固定 statement/witness と gadget の
組み立て例がある。`CircuitBuilder` は sparse LC を正規化し、決定的な canonical
artifact を生成する。

- 32/64/128 ビット範囲では各ビットに `b * (b - 1) = 0`、値に
  `Σ 2ⁱbᵢ = value` を課す。limb 方式ではなく bit decomposition を採用するため、
  `limb = 2^64` という入力ベクトルは存在しない。bit witness が 0/1 以外なら
  boolean 制約で拒否し、`bit = 2` を negative vector に含める。
- bounded sum は各被加数と結果を個別に範囲拘束し、線形の合計等式を課す。
  128 ビット以下の二項和は 2¹²⁹ 未満で ℓ より小さいため、等式の整数解釈が
  保存される。4 項和も 2¹³⁰ 未満。整数の乗算について同様の推論を無条件に
  適用しない。
- 2 inputs / 2 outputs の保存例では 4 金額を range 拘束し、
  `totalIn = totalOut` を線形制約で課す。公開 amount、秘密 witness、
  commitment に同じ値を使う。
- select は `dir * (right - left) = out - left` の 1 乗算制約で表す。
- ownership は `value * inverse = 1` で nonzero を拘束する。0 は拒否する。
- 32-level 任意方向 path の membership fixture は synthetic である。固定ハッシュを
  選定していないため、暗号学的 Merkle membership として扱わない。BN254 定数の
  流用や単一ラウンド加算 hash を実用例にしない。
- 既存 Pedersen コミットメントの開示知識を証明する場合は、秘密 witness と
  元の非ゼロ blinding を渡す。検証者は独立に取得した順序付きコミットメントを
  `verify_with_commitments` / `verifyWithCommitments` に渡す。通常の `verify` は
  envelope のコミットメントを statement として検証する。proof 内の commitment の
  自己申告を、既存 note 等との一致証明にはしない。リプレイ防止の状態管理は
  caller の責務。

## Wire と FFI

proof envelope は
`BPR1P || revision:u16LE=2 || circuit-id:[32] || commitment-count:u32LE || proof-length:u32LE || proof-body || commitments`。
header は 47 バイト。順序付き公開入力は別バッファとして渡す。proof-body は上流の
一相 `R1CSProof::to_bytes()` で、第 1 バイトは 0。長さは
`1 + 32 × (13 + 2 × log₂(paddedGates))`。回路・proof とも末尾の追加バイトを
拒否する。検証では expected body length、commitment count、circuit ID を重い
MSM より前に検査する。

Merlin の初期ラベルはプロファイル名。以下を順に追加して上流 Prover/Verifier に
渡す。Merlin が各メッセージの長さをフレーミングする。

| ラベル | 値 |
| --- | --- |
| `proof-system-version` | `append_u64(2)` |
| `circuit-id` | 承認済み回路の全バイト列の SHA-256 |
| `generator-profile-hash` | ASCII `zkcrypto-bulletproofs-5.0.1/ristretto255/pedersen-default/gens-sha3-chain/max-65536/parties-1` の SHA-256 |
| `application-context` | 呼び出し側指定の最大 1024 バイト |
| `public-inputs` | 正準スカラーの連結。回路が個数を固定 |
| `commitment-count` | `append_u64` でコミットメント個数 |

上流の R1CS ドメイン分離に続き、順序付きコミットメントごとに `V` メッセージを
追加する。ネットワーク、用途、セッションを識別したい呼び出し側は、曖昧性のない
文脈エンコードを指定する。リプレイ防止に使うセッション ID は呼び出し側で発行と
使用済み状態を管理する。異なる回路編成、生成器導出、transcript 変更には新しい
circuit ID またはプロファイル revision が必要。

C ABI は単一の inspect / required_proof_len / prove / verify /
verify_with_commitments / validate を提供する。旧 symbol と新 symbol の二重提供は
しない。

- `rustcrypto_bulletproofs_r1cs_inspect(circuit, circuit_len, output, capacity)` は
  91-byte canonical inspect blob を書き、書込長を返す。
- `rustcrypto_bulletproofs_r1cs_required_proof_len(circuit, circuit_len)` は
  承認済み回路から必要な envelope 長を返す。
- `rustcrypto_bulletproofs_r1cs_prove` の引数は circuit、public、witness、
  blindings、context の順にポインタと長さ、その後に出力ポインタと容量。
  空の blindings は CSPRNG を選択する。成功時に書き込んだバイト数、失敗時に
  負値を返す。呼び出し側が出力バッファを確保する。
- `rustcrypto_bulletproofs_r1cs_verify` は circuit、public、context、proof の順に
  ポインタと長さを取り、有効なら 1、数学的に無効または circuit ID が異なるなら 0、
  形式エラーなら負値を返す。
- `rustcrypto_bulletproofs_r1cs_verify_with_commitments` は同じ引数に独立取得した
  順序付き commitment を加える。
- `rustcrypto_bulletproofs_r1cs_validate` は対象を示す u32 とポインタ・長さを取り、
  成功時は 0。対象番号は 0 が proof、1 が公開入力、2 が commitments、3 が回路。
- C ABI では長さ・容量は `size_t`、戻り値は `int32_t`。unwind を越境させない。

inspect blob は
`BPR1I || revision:u16LE || circuit-id:[32] || 13 × u32LE`
で、13 fields は public_inputs、witness、committed、constraints、
linear_constraints、multiply_constraints、total_terms、actual_gates、
padded_gates、proof_body_len、proof_len、generator_bytes、circuit_bytes。

| 値 | 意味 |
| ---: | --- |
| -1 | 非正準形式、旧形式、未知の revision、切り詰めなど |
| -2 | プロファイル上限超過 |
| -3 | 個数の不一致または不正な回路個数 |
| -4 | 制約を満たさない witness |
| -5 | blinding 生成時の CSPRNG エラー |
| -6 | 上流エラーまたは捕捉可能な panic |
| -7 | NULL、アドレス範囲のオーバーフロー、出力容量不足 |

入力が空なら NULL を許容する。呼び出し側が非空バッファを指すポインタの有効性と、
宣言した長さの読み書きを保証する。Rust が参照を生成する前に NULL、長さ、アドレス
演算を検査する。FFI 実行中に他スレッドからバッファを書き換えない。入力の witness
と blindings の所有権は呼び出し側にあり、Rust 側のデコード済み witness と一時
blinding は best-effort で消去する。上流の内部一時領域やランタイムのコピーを
含めた完全な消去は未検証。JS の `prove` と `proveWithBlindings` は返却時に引数の
秘密バッファを消去する。WASM のトラップ時は Worker の `finally` で秘密配列を
消去する。

## API の使用例

Rust の `CircuitDefinition` は回路バイト列を一度パースして再利用できる。公開入力、
witness と proof の各スライスを対応する型に包んで呼び出す。

```rust
use rust_crypto_ffi::bulletproofs_r1cs::{
    CircuitDefinition, Proof, PublicInputs, Witness,
};

let circuit = CircuitDefinition::from_bytes(approved_circuit_bytes)?;
let inspect = circuit.inspect();
let proof = circuit.prove(PublicInputs(public_bytes), Witness(witness_bytes), context)?;
let valid = circuit.verify(PublicInputs(public_bytes), context, Proof(&proof))?;
```

Nim では公開入力・witness・開示用 blinding・コミットメントを個別の 32 バイト型で
渡す。`loadProof` は受信した envelope を検査してから証明型に変換する。
`inspect` は circuit ID、counts、actual / padded gates、proof 長を返す。

```nim
import rustcrypto

let circuit = BulletproofsR1cs.loadCircuit(approvedCircuitBytes)
let metadata = BulletproofsR1cs.inspect(circuit)
let proof = BulletproofsR1csProver.prove(circuit, publicInputs, witness, context)
doAssert proof.toBytes.len == BulletproofsR1cs.requiredProofLen(circuit)
let received = BulletproofsR1cs.loadProof(proof.toBytes)
let valid = BulletproofsR1cs.verify(circuit, publicInputs, context, received)
```

JS は wasm-bindgen のモジュールを初期化し、各入力を `Uint8Array` で渡す。
`inspect` は 91-byte blob、`requiredProofLen` は承認済み回路の envelope 長を返す。
`prove` が返す envelope を `verify` へ渡せる。`proofCommitments` は構造検証済みの
連結コミットメントを取得する。Worker では生成時に
`{ circuit, publicInputs, witness, context }`、検証時に
`{ circuit, publicInputs, context, proof }` を送信する。既存開示を使う生成では
`blindings`、独立に取得したコミットメントを照合する検証では `expected` を追加する。
Worker は `{ result, metrics }` または `{ error }` を返す。秘密をログや fixture に
混入させない。

### u128 変換例

```rust
// Rust: 16-byte LE u128 を canonical 32-byte scalar へ zero extend
let amount: u128 = 100_000_000_000_000_000_000; // 100 * 10^18
let mut field = [0u8; 32];
field[..16].copy_from_slice(&amount.to_le_bytes());
assert!(amount < (1u128 << 128));
```

```nim
# Nim: hi/lo uint64 から 16-byte LE を作る
proc amountBytes(value: uint64): array[16, byte] =
  for i in 0 ..< 8:
    result[i] = byte((value shr (8 * i)) and 0xff)
```

```js
// JS: bigint から 16-byte LE。Number は 2^53 超に使わない。
function amountBytes(value) {
  if (typeof value !== "bigint" || value < 0n || value >= (1n << 128n)) {
    throw new RangeError("amount out of u128 range");
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = Number((value >> BigInt(8 * i)) & 0xffn);
  return out;
}
```

## Consumer migration / breaking changes

この更新は Bulletproofs R1CS に限った明示的な破壊的変更である。

- 旧 BPC1 circuit artifact と BPPF v1 proof は受理されない。保存済みの開発用
  circuit、proof、fixture、golden vector は新形式で再生成する。旧形式の変換 API は
  提供しない。旧成果物は Git 履歴・既存タグで参照し、このリポジトリの runtime には
  残さない。
- Rust は `CircuitDefinition` の API 名を維持するが、wire と capacity は変わる。
  `proof_len()` / `inspect()` から出力バッファ長と metadata を取得する。
- Nim は `BulletproofsR1cs` / `BulletproofsR1csProver` の API 名を維持する。
  `maxWitness = 1024` などの固定値を前提にせず、`inspect` と
  `requiredProofLen` を使う。旧 `loadCircuit` に BPC1 bytes を渡すと
  `BulletproofsR1csError` になる。
- WASM / Worker は同じ artifact/proof wire を共有する。旧 envelope の byte offset
  を前提にしたコードを更新し、`inspect` / `requiredProofLen` を使う。
- feature flag は実験ゲートの `bulletproofs-r1cs-poc` /
  `bulletproofs-r1cs-web-poc` のみ。世代別 flag は追加しない。
- 旧 artifact を配布していた開発用 state は reset し、release notes と consumer
  の再ビルド手順にこの破壊的変更を記載する。
- 既存の Groth16 / PLONK / Halo2 / Plonky2 / Plonky3 の API・wire には変更を
  加えない。

## ビルドと測定

> **Historical / superseded（ADR-0126）:** 以下の Node/Chromium/Web Crypto/Node WASI
> 実行経路、`wasm-bindgen`/Playwright/npm 手順、旧測定値は記録時点の証跡であり、
> 現在のテスト実行経路・継続保証ではない。測定値は履歴として保持する。現在の
> 検証は Native Nim tests、Wasmer/WASI（この profile は capability table 上
> Supported: `bash ci/test_bulletproofs_wasi.sh` が `tests/wasi/bulletproofs_suite.nim`
> を 12 tests PASS、書込み可能 preopen + guest パス引数）、Bare Wasm build/link
> validation only（`ci/build_wasm.sh --profile bulletproofs_r1cs` +
> `ci/wasm/bulletproofs_probe.nim` で final link PASS、imports 0、
> `rustcrypto_bulletproofs_r1cs_validate` 到達。実行 PASS ではない）である。
> Wasmer/WASI は Browser / Web Crypto / ICP host API の実行を保証しない。手順は
> [test-platform-runbook.md](engineering/test-platform-runbook.md)、対応は
> [wasi-capability-table.md](engineering/wasi-capability-table.md) を参照する。

| 対象 | 現行サポート範囲 | 旧テスト基盤の記録（historical） |
| --- | --- | --- |
| Linux x86_64 | Rust、C ABI、Nim（Native） | 同左 |
| macOS arm64 | 既存ライブラリの CI。本 profile 未検証 | 同左 |
| wasm32-unknown-unknown | S3 Build-only（`ci/build_wasm.sh --profile bulletproofs_r1cs` + `ci/wasm/bulletproofs_probe.nim`: final link PASS、imports 0、`rustcrypto_bulletproofs_r1cs_validate`。実行保証なし） | 旧記録: Node 24 と Chromium の module Worker（Web Crypto secure context 必要） |
| wasm32-wasip1 | Supported（`ci/test_bulletproofs_wasi.sh` で `tests/wasi/bulletproofs_suite.nim` 12 tests PASS、書込み可能 preopen + guest パス引数） | 旧記録: Node 24 の WASI Preview 1 で Rust Verifier を起動 |
| ICP canister | 対象外（実行保証しない） | 未達（PocketIC / 実 canister の RNG・命令数・memory 未測定） |

現在のテスト入口は `nimble test -y` / `ci/test_native.sh`、WASI は
`ci/test_bulletproofs_wasi.sh`（内部で `ci/test_wasi.sh` を利用）、Bare Wasm は
`ci/build_wasm.sh --profile bulletproofs_r1cs` である。旧手順では Rust stable、
Clang の wasm32 対応版、Nim 2.2、Node 24、Python 3、wasm-bindgen-cli 0.2.129、
Playwright/Chromium が必要で、`web/groth16-prover` で `npm ci` と
`npx playwright install chromium` を実行し、`./ci/test_bulletproofs_r1cs.sh` を
実行した。旧 script は成果物の出力先を第一引数に取り、WASM、生成された証明、測定
JSON/CSV、peak RSS、測定環境を出力した。これらは現在の正規入口ではない。
Cargo は `--locked` を使用し、試験用 Cargo target ディレクトリを分離する。Nim は
`-d:rustcryptoBulletproofsR1csPoc -d:rustCryptoProfile=bulletproofs_r1cs`
で同じ実験ビルド（`dist/<target>/bulletproofs_r1cs/` の方式別 bundle）を選ぶ。
旧 `-d:rustCryptoBulletproofsArchive` は移行エラーになる。

以下の測定は旧テスト基盤時点の historical な記録である。各ケースは warmup 1 回と
測定 10 回の平均。生成器構築・proof エンコード/デコードを
と別送の公開入力を合わせたバイト数。アプリ文脈はホスト側で別途指定するため含めない。
peak RSS は全ケースを回す native プロセスの値。WASM の測定は乗算ケースのスモーク
試験で、linear memory・バイナリサイズ・SHA-256 を記録する。WASI 命令数は Node の
ホストから取得していない。

ブラウザで生成する際は、同じ origin から `worker.mjs` と wasm-bindgen の `pkg/` を
配信し、CSP で `worker-src 'self'` と `script-src 'self' 'wasm-unsafe-eval'` を
許可する。Worker へ witness/blindings の `ArrayBuffer` を transfer できる。時間制限は
ホスト側で Worker を終了して適用する。WASM memory ceiling と artifact/worker
transfer の制限はホスト依存であり、application 側で上限を設ける。

### 旧テスト基盤の実測値（historical / superseded）

2026-11-29、Linux x86_64 / AMD EPYC、Rust 1.99.1、Nim 2.2.12、Node 24.22.1、
wasm-bindgen 0.2.129、Chromium 158 の観測値。native は warmup 1 回、測定 10 回の
平均。proof は毎回異なる。

| ケース | 制約 | actual / padded gates | proof body | envelope / payload | prover ms | verifier ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| range32 | 33 | 48 / 64 | 801 | 880 / 880 | 20.7 | 5.1 |
| range64 | 65 | 96 / 128 | 865 | 944 / 944 | 34.2 | 7.3 |
| range128 | 129 | 192 / 256 | 929 | 1,008 / 1,008 | 64.7 | 12.6 |
| sum128 | 388 | 577 / 1,024 | 1,057 | 1,168 / 1,168 | 246.1 | 48.9 |
| composite (4 x u128 + sum + 32-level synthetic path + ownership) | 649 | 899 / 1,024 | 1,057 | 1,264 / 1,360 | 260.0 | 46.1 |
| multiplication | 2 | 1 / 1 | 417 | 528 / 592 | 0.9 | 0.4 |

capacity sweep（synthetic、1 committed witness）:

| actual gates | padded | circuit bytes | proof body | prove ms | verify ms | peak RSS KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 2,048 | 247,831 | 1,121 | 667 | 100 | 11,656 |
| 8,192 | 8,192 | 991,255 | 1,249 | 2,475 | 402 | 41,524 |
| 32,768 | 32,768 | 3,964,951 | 1,377 | 9,890 | 1,526 | 150,044 |
| 65,536 | 65,536 | 7,929,879 | 1,441 | 19,651 | 3,391 | 297,452 |

composite の WASM smoke は Node prover 936.6 ms / verifier 120.6 ms、Chromium
Worker prover 793.4 ms / verifier 150.1 ms、WASI verifier 130.7 ms（起動込み）、
linear memory 8,716,288 bytes（WASI は 6,094,848 bytes）。Node / Worker / WASI が
生成した proof は native verifier で受理された。詳細と SHA-256 は
[`docs/engineering/benchmarks-bulletproofs-r1cs.md`](engineering/benchmarks-bulletproofs-r1cs.md)
に記録する。

ICP は PocketIC / 実 canister が環境になく **未達（not_run）**。Node WASI 成功を
ICP の安全な RNG 保証や instruction 上限の根拠にしない。ICP 対応は完了扱いに
しない。
