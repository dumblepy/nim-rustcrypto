# Zakura external circuit Worker sample

`client.mjs` と `worker.mjs` は、外部 consumer 向けの module Worker サンプルです。
このサンプルは未検証（untested sample）であり、本リポジトリのテスト基盤では
ビルド・実行しません。

`worker.mjs` は `./pkg/zakura_external_circuit_wasm.js` を import します。
この `pkg/` は `wasm-bindgen` の出力を想定していますが、テスト基盤では
生成・同梱しません。利用する場合は外部 consumer 側で自身の環境に合わせて
wasm-bindgen 出力を生成し、`pkg/` へ配置してください。

本リポジトリの検証経路は Native Nim、Wasmer 上の WASI、Bare Wasm の
build/link 検証です（`docs/adr/ADR-0126-nim-centered-test-platform.md`）。
