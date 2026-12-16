# Plonky3 外部 AIR の ICP 検証器

実験用 DepositLike と SpendLike の Rust と Nim の canister を同じ verify-only
archive bundle に静的リンクする。両方の canister で SHA-256 を呼び出せる。
Nim の C 出力は freestanding の入口だけをリンクし、実行時は Rust の
検証器と SHA-256 を同じ manifest の依存関係から解決する。

この canister example の Rust/Nim source は外部 consumer 向け参考として保持するが、
ICP/PocketIC 実行テストは ADR-0126 で本リポジトリの必須保証から外した。
旧手順の `ci/test_plonky3_application_ic.sh` と `web/groth16-prover` の JS 依存は
削除済みである。

既に生成した外部 AIR fixture を使用する場合は、そのディレクトリを
`PLONKY3_IC_FIXTURES` に指定する。必要なファイルは `deposit.proof`、
`deposit.public`、`spend.proof`、`spend.public`、`spend_u128.proof`、
`spend_u128.public`、`spend_u128_prf.proof`、`spend_u128_prf.public`、
`prf_unit.proof`、`prf_unit.public`。
Chromium で生成した `*-proof.bin` と `*-expected.bin` の組も読み込める。

## Candid

`verify` は `blob` を一つ受け取る。内容は AIR ID、AIR revision、
proof envelope のバイト数、expected public envelope のバイト数を表す
little-endian u32 四つと、続く二つの envelope。対応する ID は
DepositLike の 3、SpendLike の 4、P1 u128 composite の 6、
その full-digest PRF composite の 8、PRF 単体の 9。revision は 1 と 2 を
受け付け、6/8/9 は revision 1 のみが実際に解決される（それ以外は Rust
dispatch が `INVALID_PARAMETER` を返す）。撤回済みの AIR 7 は登録されず、
全入口で拒否される。
proof envelope の上限は 1 MiB、public envelope の上限は 1,086 bytes
（AIR 8 の 326 bytes、AIR 9 の 94 bytes を含む）。二つの長さと全体の長さを照合し、範囲外の
入力を検証前に拒否する。アプリケーションが独立に構成した expected public
envelope を渡す。

返答の `blob` は 24 bytes。

| オフセット | 型 | 内容 |
| ---: | --- | --- |
| 0 | i32 LE | 検証ステータス。Candid または transport の異常は −100 |
| 4 | u64 LE | 検証器呼び出し区間の instructions |
| 12 | u64 LE | update 入口から返信直前までの instructions |
| 20 | u32 LE | Wasm メモリページ数 |

`sha256` は 64 KiB 以下の入力を受け付け、成功時は32バイトの digest を
返す。入力形式や長さに異常がある場合は空の `blob` を返す。

## 計測

スクリプトは PocketIC に両方の Wasm を install・upgrade し、同一 fixture
の正負、初回検証、AIR を交互に実行した計測、SHA-256 の既知解を確認する。
`measurements.json` に全引数サイズ、メモリ、Wasm import/export、実測
cycles balance 差と、13ノード適用サブネットの料金による推定値を保存する。
推定値は Candid 引数と入口から返信直前までの instructions を使う。
PocketIC の結果はローカル実験の値で、実ネットのデプロイではサブネットと
実際の ingress サイズで予算を検証する。
[ICP の cycle 料金](https://docs.internetcomputer.org/references/cycle-costs/)
