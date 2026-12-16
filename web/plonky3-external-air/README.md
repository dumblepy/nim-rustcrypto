# Plonky3 外部 AIR Worker

`client.mjs` は module Worker の所有者です。初回の `init` で WASM を初期化し、`inspect` は承認済み AIR の canonical manifest と入力上限を返します。利用側で manifest の SHA-256 を承認値に固定してください。証明時の `expected` は別途構成した公開値 envelope です。返された proof をサーバー側でも独立に検証します。

```js
import { Plonky3Worker } from "./client.mjs";

const worker = new Plonky3Worker();
const key = { air: 3, revision: 1 };
await worker.request("init");
const descriptor = await worker.request("inspect", key);
// 承認した manifest と照合してから witness および expected を渡す。
const { proof } = await worker.request("prove", {
  ...key, witness, expected: expected.slice(),
});
const { valid } = await worker.request("verify", {
  ...key, proof: proof.slice(), expected: expected.slice(),
});
worker.cancel();
```

入力の `Uint8Array` はバッファ全体を専有し、`postMessage` で所有権を Worker に移します。保持が必要な公開値はサンプルのように複製してください。Worker は証明処理後に JS の witness を消去し、Rust アダプターも入力バッファを消去します。キャンセル時は Worker を終了し、次の操作で新規に生成します。上流 prover の中間バッファの物理的な消去は未検証です。

`sponge` は u32 の `domain` と canonical Goldilocks 要素の LE 連結 `message` を受け取り、`merkle` は 32 bytes ずつの `left` と `right` を受け取ります。成功時はいずれも `digest` を返します。バッファは証明入力と同じ転送規約に従います。

## テスト基盤での扱い

このディレクトリの `client.mjs` と `worker.mjs` は外部 consumer 向けの
未検証サンプル（untested sample）です。本リポジトリのテスト基盤では
ビルド・実行しません。`worker.mjs` が import する `./pkg/plonky3_external_air_wasm.js`
もテスト基盤では生成・同梱しません。利用する場合は外部 consumer 側で
自身の環境に合わせて wasm-bindgen 出力を生成し、`pkg/` へ配置してください。

本リポジトリの検証経路は Native Nim、Wasmer 上の WASI、Bare Wasm の
build/link 検証です（`docs/adr/ADR-0126-nim-centered-test-platform.md`）。
