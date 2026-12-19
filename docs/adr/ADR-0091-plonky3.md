# ADR 0091: Plonky3 transparent STARK with hiding FRI

状態: **Experimental（本番採用不可）**

日付: 2026-11-29

関連: `docs/plonky3.md`、`docs/engineering/benchmarks-plonky3.md`、
`docs/zkp-dependencies.md`、Branch 91 ルール、ADR 0085（Spartan+WHIR blocked）

## Decision

Plonky3 0.8.0（stable 系列）を固定し、`p3-uni-stark` + `p3-fri::HidingFriPcs` +
`p3-merkle-tree::MerkleTreeHidingMmcs` による透明 STARK プロファイルを、
**experimental な optional feature** として追加する。

- 追加は `plonky3` Cargo feature のみ。既定の static archive、既存の
  Groth16/PLONK/Halo2/Plonky2/Poseidon/Bulletproofs の API・wire format・
  fixture は変更しない。
- `plonky3-verify-only` では `rustcrypto_plonky3_prove` を export しない。
- Synoria Wallet #91 の s4-token、Note/Nullifier、台帳は変更しない。
- 独立監査・本番 gate が完了するまで mainnet 資産用途で default enable しない。
- 性能目標（raw proof ≤32/128 KiB、ICP verify ≤200M/500M instructions）は
  本プロファイルでは未達。詳細は `docs/engineering/benchmarks-plonky3.md`。

### Application profile and ownership

Plonky3 application proofs use the separate `plonky3_application` capability and
versioned profile/envelope defined by `docs/plonky3.md`. The application profile
does not alter the generic STARK API, existing proof formats, or default bundle.
Consumer AIRs own their statement semantics and public-input binding; the library
does not infer wallet policy or accept caller-selected hash parameters. The
application AIR framework is an adapter boundary, not a second owner of the
upstream proof system. Keep the upstream `p3-*` crates pinned together and use
the supported primitives directly; do not introduce a fork or a local
replacement for an upstream primitive without a new decision.

The hiding FRI construction and its current hash/profile choice remain
experimental. Lookup, recursion, aggregation, and batch-STARK paths are outside
the accepted profile. Security-advisory remediation, independent review, and
production approval are not implied by local implementation or test results.
The public application profile specification and current implementation remain the source for the operative envelope and supported AIR set.

## Context

Halo2 IPA（#85/#87/#88）は BN254 上で trusted setup 不要の検証を実現したが、
大規模回路では ICP verify instructions と PK 配布サイズが課題になった。
Plonky3 は透明 FRI PCS と小さい有限体を持ち、hiding PCS も stable 0.8.0 に
含まれる。まず「実際に hiding proof を生成・完全検証でき、正負テストと
再現可能な native/WASM/Nim 実測が得られるか」を確認した。

## Upstream selection

- 選定: Plonky3 **0.8.0**（2026-09-23 公開の stable）。0.9.0-rc.2 は RC のため
  本番前提にしない。全 `p3-*` 依存を `=0.8.0` で固定し、`Cargo.lock` に記録。
- license: 各 crate の crates.io metadata は `MIT OR Apache-2.0`。
- toolchain: edition 2024。本リポジトリの Rust 1.99.1 stable で build/test 済み。
  nightly は不要。
- 主要依存: `rand 0.10.1`、`getrandom 0.4.2`（wasm32-unknown-unknown では
  `wasm_js` feature）、`spin 0.12.3`、`itertools 0.15`、`thiserror 2`。
  `rayon` / `p3-maybe-rayon` は default feature では有効化していない。
- WASM: `wasm32-unknown-unknown` と `wasm32-wasip1` の library build が成功。
  Node 24 の WASI/wasm ホストで fixture verify と（wasm-bindgen adapter 経由の）
  entropy あり prove を実行した。atomics / threads / COOP/COEP を要求しない。
  DFT は scalar `Radix2Dit`。実ブラウザ Worker は未測定。

### Security advisory follow-up

Branch ルールが指定する Plonky3 security advisories、特に
[GHSA-vj64-rjf3-w3v7](https://github.com/Plonky3/Plonky3/security/advisories/GHSA-vj64-rjf3-w3v7)、
FRI の degree/shape 検査、transcript/challenge、grinding、batch-stark の
LogUp terminal（#2590 / #2591）は、**本 ADR の experimental 範囲では
batch-stark / lookup / recursion / aggregation を使わない**ことで回避する。
0.8.0 が各 advisory の修正版であることの独立確認は完了していないため、
本番採用の gate にはしない。未修正 advisory の有無は採用レビューで再確認する。

## Profile

| 項目 | 値 |
|---|---|
| proof system | `p3-uni-stark` |
| PCS | `HidingFriPcs`（transparent FRI） |
| base field | Goldilocks `p = 2^64 - 2^32 + 1` |
| challenge field | degree-5 binomial extension（320-bit） |
| hash | Poseidon2 Goldilocks width 12、rate 8、capacity 4 |
| app compression | 8 field input → 4 field digest（256-bit）＋capacity domain tag |
| MMCS | `MerkleTreeHidingMmcs`（salt 4 elements） |
| challenger | `DuplexChallenger` width 12 rate 8 |
| DFT | `Radix2Dit`（scalar） |
| trace | 固定 128 rows（hiding 後 degree 8） |
| FRI | log_blowup 5、48 queries、max arity 2、query PoW 16、batch PoW 16、OOD PoW 16 |
| hiding | random codewords 5（= challenge dimension）、salt 4 |
| proof envelope | `RCP3PRF1`、≤ 1 MiB |
| public envelope | `RCP3PUB1`、AIR ごとに 4 or 8 elements |
| RNG | native/WASI/Browser は OS/Web Crypto CSPRNG。verifier は entropy 不要 |

Goldilocks を選んだ理由は、31-bit field の 4 次拡大（約124-bit）では
128-bit soundness の根拠にならないため。64-bit × 5 次 = 320-bit とし、
`p3-security` の proven analysis で **128-bit（commitment collision cap）** を
確認した。128-bit を超える余裕はなく、これは出力 digest 256-bit の
birthday bound と一致する。digest を増やす場合は profile revision を上げる。
upstream の報告は複数 commitment/opening の厳密な union bound を追加では
課していないため、同等の bound を厳密に適用すると数 bit 下がり得る。
本 profile は experimental であり、128-bit を「余裕を持って達成」とは主張しない。

## Full-ZK assessment

列挙した secret-dependent artifact:

- trace columns: hiding FRI が列ごとに 128 個の一様 base-field mask を加え、
  さらに hiding MMCS が leaf を salt する。
- quotient chunks: hiding FRI が zk 用に chunk 数を倍化し、各 chunk を mask する。
- opening values: `HidingFriPcs` の proof は random polynomial の opening を
  別に持ち、batch combination challenge の前に mask される。
- randomizing polynomial: `uni-stark` の `is_zk=1` 経路で追加される。
- public values: AIR の `public_values()` に固定個数を bind し、proof 内の
  自己申告値は使わない。
- preprocessed data: 本 profile は preprocessing を使わない。
- trace length/shape: 固定 128 rows、固定 AIR width、witness 値で shape は
  変化しない。エラーで shape を漏らさないよう、witness 長は decode 前に検査する。
- proof metadata: degree_bits を 8 に固定し、未知の profile/AIR/revision を拒否。

異なる witness・同一 statement の proof、および同一 witness・独立 randomness の
proof が異なることは native/Nim テストで確認した。ただしこれは hiding PCS の
mask が効いていることの確認であり、独立した full-ZK 証明ではない。
**独立監査前は full-ZK を主張しない。**

## DoS / codec

- proof envelope ≤ 1 MiB、public envelope は AIR ごとの固定長。
- bincode body は宣言 length を上限に decode し、magic/version/profile/AIR/
  revision/length/trailing を先に検査する。
- decode 後に degree_bits、commitment roots、trace opening width、quotient
  chunk count、random opening、FRI commit count、query count、final poly
  length を検査する。未知 shape は crypto verifier に渡さない。
- trace height は 128 固定。最大 trace 長の任意指定は受け付けない。
- 1 MiB は ICP ingress の無料枠ではない。実測 total cycles は未計測。
- bincode/serde の size hint は cautious だが、完全な独自 bounded visitor では
  ない。proof 最大長と shape 検査で allocation を bound する。将来の fuzz で
  追加の allocation 上限を検証する。

## Consequences

- 透明 setup、証明者/検証者の分離、WASM/Nim 統合、hiding proof の正負テストが
  得られた。
- proof が大きく（P0 371,295 bytes、P5 904,503 bytes）、Halo2 IPA の proof 4,364 bytes と
  比較して ingress コストが大きい。raw proof 目標は未達。
- 128-bit は collision cap ちょうどで、余裕がない。
- 実ブラウザ測定と PocketIC/ICP 環境固有計測は本 branch のスコープ外。
  wasm32 の Node ホスト実行と WASI verify は確認済み。
- 本 profile は experimental。本番採用は別 ADR・独立監査・実測 total cycles の
  承認後。
