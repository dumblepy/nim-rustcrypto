> **DEPRECATED — legacy opt-in only（0.4.0 Stage C で標準 bundle / `full` から除外済み）。**
> この Groth16/BN254 prover は新規資産の発行・支出認可に使用しない。標準 default
> bundle に `groth16_prover` archive は含まれない。0.4.0 以降は明示 opt-in が必要:
> Cargo `full,bn254-legacy` / `minimal,bn254-legacy`、Nim
> `-d:rustcryptoBn254Legacy` + `nimble fetchRustFfiBn254Legacy`（wasm では prover
> module は非公開）、または `rustcrypto-ffi-bn254-legacy-v<version>-<target>.tar.gz`
> （+ `.sha256`）。define なしの直接 import は compile-time fail closed、archive 欠落は
> link fail closed で silent fallback しない。opt-in 時の既存 API / wire の意味は不変。
> 旧 proof / root / PK / VK / SRS の再利用・変換・cast は禁止し、旧 proof の再生成・
> 検証成功は履歴互換のみで新規認可の根拠にしない。移行先は **Goldilocks / Plonky3**、
> 次に **Pasta / Zakura**。**Groth16/BLS12-381 prover** は experimental / opt-in
> fallback（v2-only、単独 setup / 監査・production 未承認、AI-safe / PQ-safe では
> ない）であり、BN254 からの暗黙移行はない。詳細は
> [v0.4.0 release notes](releases/v0.4.0.md)、
> [migration guide](migration-bn254-field-profiles.md)、
> [Groth16 / BLS12-381 prover](groth16-bls12381-prover.md) と
> [ADR-0110](adr/ADR-0110-groth16-bls12381.md) を参照する。

# Groth16/BN254 proof 生成

> **Historical / superseded（ADR-0126）:** 以下の Browser/Node/Chromium/WASI/
> PocketIC 実行手順と `ci/test_groth16_web.sh` は記録時点の旧テスト基盤のものであり、
> 現在のテスト実行経路・継続保証ではない。JS テスト基盤は廃止され、現在の検証は
> Native Nim tests、Wasmer/WASI（対応範囲は capability table）、Bare Wasm
> build/link validation only で行う。Wasmer/WASI は Browser / Web Crypto / ICP
> host API の実行を保証しない。詳細は
> [ADR-0126](adr/ADR-0126-nim-centered-test-platform.md) と
> [test-platform-runbook.md](engineering/test-platform-runbook.md) を参照する。

Nim native: `rustcrypto/algorithm/groth16_prover`。
Rust: `rust_crypto_ffi::groth16_prover`。
Browser/Node の `web/groth16-prover` WebAssembly bridge は旧テスト/サンプル経路の
記録であり、現在のテスト保証ではない。

0.4.0 以降、直接 import には `-d:rustcryptoBn254Legacy` と legacy asset
（`nimble fetchRustFfiBn254Legacy`）が必要である。

```nim
# 例: nim c -d:rustcryptoBn254Legacy ...
import rustcrypto/algorithm/[bn254, groth16, groth16_prover]

var circuit = Groth16Bn254Prover.circuit(publicCount = 1, privateCount = 1)
let secret = circuit.privateInput(0)
let square = circuit.mul(secret, secret)
circuit.enforceEqual(square, circuit.publicInput(0))

# 開発用 single-party setup。本番では承認済み回路と監査済みの鍵配布を使う。
let keys = Groth16Bn254Prover.setup(circuit)
let nine = fromHexFr("0000000000000000000000000000000000000000000000000000000000000009")
let three = fromHexFr("0000000000000000000000000000000000000000000000000000000000000003")
let proof = Groth16Bn254Prover.prove(circuit, keys.provingKey, [nine], [three])
doAssert Groth16Bn254.verify(keys.verifyingKey, proof, [nine])
```

public/private input の順番はビルダーで指定した slot 順。
`add`, `mul`, `constant`, `enforceEqual`, `poseidon`, `select`, `enforceRange`,
`boundedSum`, `merkleRoot`, `prf` を組み合わせる。
すべての公開結果を `enforceEqual` で拘束する。ビルダーはアプリの承認方針を推測しない。
値保存では入力群と出力群を各々 `boundedSum(..., 64)` または 128 bit で計算して等値拘束する。
秘密値→公開 commitment/Nullifier には用途別 domain の `prf` を使い、出力を公開入力に拘束する。
この PRF は楕円曲線上の公開鍵生成 API ではない。

`setup` は caller-owned buffer に鍵を書き、`prove` は 256-byte proof を返す。
Nim は不正 witness、回路不一致、非正規 field、乱数失敗を `ValueError` として扱う。
上限は public/private 各 256、命令 1024、制約 32768、PK 16 MiB。
内部の一時 witness は消去する。呼出元が所有する witness 配列は
`Groth16Bn254Prover.clearWitness(witness)` で使い終わった直後に消去する。
この処理は volatile write を使うが、それ以前に作った別のコピーまでは消去しない。
C ABI の引数と callback は `ffi.nim`、フォーマットと信頼境界は
[ADR 70](adr/0070-groth16-prover.md) に定義している。

## ブラウザ・Node・WASI・ICP の実行（historical / superseded）

> この節は旧テスト基盤の歴史的記録である。現在のテスト手順として再利用しない。
> 現在の Native 検証は `nimble test -y` / `ci/test_native.sh`、WASI は `ci/test_wasi.sh`
> （capability table 上この legacy prover は WASI/Bare 非対応）、Bare Wasm は
> `ci/build_wasm.sh` の build/link 検証のみである。

必要なもの（当時）: Rust と wasm32-unknown-unknown/wasm32-wasip1 target、wasm 対応 clang、
Node 22 以上、wasm-bindgen-cli **0.2.129**、Playwright の Chromium 実行依存。
`cargo install --locked wasm-bindgen-cli --version 0.2.129` で CLI を入れる。

リポジトリのルートで `./ci/test_groth16_web.sh` を実行する。
setup の成果物は毎回 mktemp に生成し、リポジトリや配布 archive に含めない。
独自回路の開発用 setup は、Rust 作業ディレクトリから
`cargo run --release --example groth16_prover_setup -- /tmp/keys /path/to/circuit.bin`
で行う。回路ファイルは Nim の `circuit.toBytes()` または Rust の `Circuit::to_bytes()` で出力する。
スクリプトは以下を実行する。

1. OS CSPRNG を使う開発用 setup。回路/PK/VK と SHA3-256 manifest を生成。
2. ブラウザ専用 WASM bridge をビルドし、Chromium で witness=3/public=9 の proof を生成。
3. 同じ入力でも proof が毎回変わること、不正 witness を拒否することを確認。
4. WASI に既存 Verifier をリンクした実行ファイルで、browser proof と Node proof を検証。
5. 承認済み VK をビルド時に固定した IC adapter を PocketIC にインストールし、
   browser proof の検証と公開入力改変の拒否を確認。命令数と update cycles の差を記録。

`index.html` を手動で使う場合は、`pkg/` と `artifacts/` を同じディレクトリの配下に置き、
localhost の HTTP サーバーで配信する。秘密 witness をサーバーに送る endpoint はない。
本番 UI は専用 Worker 内で実行し、終了時に Worker を破棄する構成を推奨する。
JS bridge 自体は setup・固定 seed・任意 VK 承認 API を公開しない。

IC サンプルは `examples/groth16-ic-verifier`。Verifier の既存ソースを直接参照し、
prover やランダム生成器を canister にリンクしない。
`GROTH16_APPROVED_VK=/absolute/path/vk.bin` をビルド時に必須とし、未指定ならビルドに失敗する。
update `verify` は **raw bytes** (`proof[256] || publicInputs[32*n]`) を受け取り、
`status i32 LE || instructions u64 LE || memoryPages u32 LE` を返す。
Candid/ICRC/送金 API ではなく、アプリ側で承認済み root、nullifier の一意性、
再実行防止、呼出元の権限、状態更新を別途実装するための最小例である。

## 検証と本番の境界

[実測と再現コマンド](engineering/misc/groth16-prover-validation.md)、[ADR](adr/0070-groth16-prover.md) を参照。
単独 setup、未監査のビルダー、ライブラリ内部までの完全な秘密消去未保証を含む。
この追加だけで本番の Shielded UTXO 回路・ceremony が完成したとは扱わない。
Groth16/BN254 は 0.4.0 で deprecated legacy / opt-in 化されており、
production 承認・独立監査完了・AI-proof / PQ-safe ではない。旧 PK / VK / proof を
再利用・変換・cast してはならない。
