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

## Chromium 試験

`wasm32-unknown-unknown`、`wasm-bindgen-cli 0.2.129`、Node.js と既存の Playwright 依存が必要です。Playwright は `web/groth16-prover` で `npm ci` と `npx playwright install chromium` を実行して準備します。

```sh
bash ci/test_plonky3_application_web.sh /tmp/plonky3-application-web
```

このコマンドは実 Chromium Worker で合成 Deposit/Spend の証明と完全検証、改変公開値、不正長、SHA-256 manifest、hash 既知解、キャンセル、Web Crypto 失敗を確認します。同じ証明を native Rust でも確認します。証明・公開値・manifest は `fixtures/` に保存します。秘密 witness は成果物に含めません。

`worker-metrics.json` には WASM 初期化時間、Worker 内の経過時間、メッセージ往復時間、WASM 線形メモリーのバイト数を記録します。線形メモリーは Worker 内の WASM high-water に対応し、プロセス RSS や JS ヒープは含みません。反復数は `PLONKY3_BROWSER_REPETITIONS` で設定できます。生成した `runtime/` は test fixture export を省いた配布例です。実験用途に限定し、拡張機能とモバイル WebView の動作は未検証です。
