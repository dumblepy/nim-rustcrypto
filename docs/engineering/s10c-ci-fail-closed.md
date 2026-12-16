# S10c T-A01 — 必須 runtime/CI の fail closed 化

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: 実装済み（strict gate / contract test / workflow・Nimble 配線 / 文書）。
対象: #124 の PR 用 runtime gate。実装・暗号 profile・circuit の変更ではない。

## 1. 目的と問題

従来の `ci/test_zakura_external_runtime.sh` は、ICP `0x2_0004` の PocketIC
実行が失敗しても `ic_prf_status="BLOCKED ..."` と記録して exit 0 に到達し得た。
また Chromium Worker / PocketIC の欠落が「NOT MEASURED」のまま PASS 扱いに
見える経路があり、必須 target の失敗・欠落・timeout が PR gate を通過する
余地があった。S10c T-A01 では、必須 runtime の判定を次の原則に統一する。

- 必須 target の子 process 非ゼロ、prerequisite 欠落、timeout、必須 report の
  missing/false/unknown はすべて非ゼロ終了。
- 承認済み例外だけを明示的に許可し、例外を PASS と表示しない。
- ローカル開発用の任意実行は明示的な環境変数でのみ有効にし、PR/最終検証では
  必ず strict（既定）を使う。
- 任意 benchmark・external-git・`0x2_0003` ICP を必須 target と混同しない。

## 2. 変更した script と strict mode

| script | 既定 | 開発用の明示モード | 必須（strict） | 承認済み例外 / 任意 |
|---|---|---|---|---|
| `ci/test_zakura_external_runtime.sh` | strict | `ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1` | native C ABI、Nim × 2 circuit、Node、実 Chromium module Worker、WASI 2 circuit、ICP `0x2_0004`、verify-only symbol/manifest、core archive isolation | `0x2_0003` ICP は build PASS + 既知 init timeout のみ。P2 n=20 bench は `ZAKURA_EXTERNAL_RUN_BENCH=1` の任意実行 |
| `ci/test_plonky3_application_web.sh` | strict（optional なし） | なし | AIR 3/4/6/8/9（3/4 は revision 1+2）の Node/WASM prove+verify、実 Chromium Worker、wasm32-wasip1 verifier（AIR 6/8/9）、`worker-metrics.json` と `wasi-verify.txt` | なし |
| `ci/test_plonky3_application_ic.sh` | strict（PocketIC 必須） | なし | 7 AIR の Rust/Nim canister verify、全 negative、`measurements.json` | なし |
| `ci/test_groth16_bls12381_web.sh` | strict | `BLS12381_WEB_ALLOW_OPTIONAL=1` | Node WASM prove/verify + WASI、実 Chromium Worker、PocketIC、T01 KAT、tamper/wrong input 拒否、各 report | browser/PocketIC は開発モードのみ NOT MEASURED 可。Node/WASI は両モードで必須 |
| `ci/test_groth16_bls12381_prf_web.sh` | strict | `BLS12381_PRF_WEB_ALLOW_OPTIONAL=1` | 上記 web pipeline + 3 proof source × 3 verifier の 9/9 matrix、`negativeFailures=[]`、`notMeasured=[]`、統合 evidence | browser/ICP は開発モードのみ NOT MEASURED 可 |

`0x2_0003` ICP の扱い:

- canister build（`verify-only`、prover symbol 不在）は strict でも必須。
- runtime は `installCode`（k=14 keygen）が既知の PocketIC poll timeout に
  なる場合だけ `BLOCKED_KNOWN_INIT_TIMEOUT` を許可する。判定は子 process の
  非ゼロ終了 **かつ** ログに `Polling has not succeeded yet` /
  `processingTimeout` 等の既知 signature がある場合に限る。
- 子 process が timeout(1) の 124/137 で落ちた場合（hang）や、既知 signature
  のない失敗は FAIL。
- 万一 `0x2_0003` が本当に PASS した場合は `UNEXPECTED_PASS` と表示し、
  ADR-0125 の代表 target としては扱わない。FAIL にはしない（実際の成功を
  失敗扱いしない）。
- `ci/test_zakura.sh` / `ci/test_plonky3_application.sh` /
  `ci/test_groth16_bls12381.sh` は T-A02 担当のため変更していない。workflow が
  strict env を渡し、親 script は既定 strict の子 script をそのまま呼ぶ。

### 2.1 必須 report の検査

- Zakura: `runtime-summary.json`（`schemaVersion`、`strict`、`status`、
  `chrome`/`icp`/`icpPrfUnit`/`node`/`wasi`/`nim`/`cAbi`）、
  `runtime-report.json`（Node proof、Worker `inWorker`、Node↔Worker
  cross-verify、PRF 負例・zeroize）、`ic-prf-unit-report.json`
  （honest status 0、negative 全拒否、release 0）、PASS 時の `ic-report.json`。
- P1 web: `worker-metrics.json` の 7 case（proof/public bytes、manifest
  digest、samples 数、Node cross-verify）、`wasi-verify.txt` の 3 PASS 行、
  WASI fixture の存在。
- P1 IC: `measurements.json` の Rust/Nim 各 7 case、10 warm samples、
  negative 8 種、unknown/truncated の `-100`/instructions 0、
  install/upgrade/cold/upgraded/hash。
- BLS web: `node-measurements.json`（WASI 正負、cache 負例、T01）、
  `browser-measurements.json`（Worker、zeroize、bad witness/entropy、
  WASI 正負、T01）、`ic-measurements.json`（valid + malformed/tampered/
  wrong input、instructions）。T01 digest の pin は従来の独立チェックを維持。
- BLS PRF: `cross-runtime-matrix.json`（`PASS`、expected/measured 9、
  9 source/verifier の PASS、negative 全 true、`notMeasured=[]`、
  `negativeFailures=[]`）と `h3-prf-web-evidence.json`（Node/WASI/Worker/
  PocketIC/T01、strict では `notMeasured=[]`）。

失敗時は `FAIL [target] reason` を stderr に出し、PASS とは表示しない。
strict の summary/evidence は `status` が完全な `PASS` であることを要求する。

## 3. failure injection と contract test

新規 `ci/test_strict_gate_contract.sh` は、各 script の判定ブロックを
**通常実行と同じ関数**で検証する。重い build は行わない。

- test-only hook: `CI_STRICT_GATE_CONTRACT_ONLY=<artifact-dir>`。
  各 script はこの変数がある場合だけ、指定ディレクトリの report を検証して
  終了する。CI・通常 gate・Nimble task は設定しない。production path は
  実 child を実行した後に同じ validator を呼ぶ。
- mock/stub: PATH 先頭に `cargo` stub を置き、`exit 1`（子 process 失敗）と
  `sleep 30`（child timeout）を注入する。compile は発生しない。
- 実 runtime 正常系: 同じ script を strict で実行して PASS を確認する
  （§5）。contract test の正常系は「実 report 形式の fixture が validator を
  通る」こと、異常系は「missing/false/unknown/timeout が非ゼロ」ことを担う。

contract test の検査項目（52 checks、2026-12-14 実行時）:

- 正常系 5 script + `0x2_0003` の `UNEXPECTED_PASS` + 明示的非 strict skip。
- 必須 report 欠落、必須 key 欠落、`strict` 不一致、未知 status、
  `0x2_0004` FAIL、Worker skip / `inWorker=false`、ICP honest 失敗、
  PASS なのに report 欠落。
- P1: report 欠落、AIR 9 欠落、cross-verify false、WASI PASS 行欠落/FAIL、
  fixture 欠落、Nim 欠落、tampered 受理、warm sample 不足。
- BLS: Node 欠落、strict での Chromium/PocketIC 欠落、`inWorker=false`、
  tampered 受理、WASI tampered 受理。
- PRF: matrix 8/9、status FAIL、negative false、NOT MEASURED、evidence
  IC NOT MEASURED、evidence 欠落。
- 子 process 失敗（5 script）と child timeout（5 script）。timeout は
  `timeout(1)` の exit 124 として非ゼロ伝播することを確認。
- BLS web の prerequisite（fixture）欠落。

## 4. workflow / Nimble 配線

`.github/workflows/test.yml`:

- `zakura` job: `ZAKURA_EXTERNAL_ALLOW_OPTIONAL=0`。strict 実行に必要な
  Node.js、wasm-bindgen 0.2.129、Playwright/Chromium、`web/groth16-prover`
  の `npm ci`（PocketIC 含む）を追加。`ci/test_zakura.sh` 経由で
  `ci/test_zakura_external_runtime.sh` が strict で 1 回だけ実行される。
- `zkp-groth16-bls12381-web` job: `BLS12381_WEB_ALLOW_OPTIONAL=0`、
  `BLS12381_PRF_WEB_ALLOW_OPTIONAL=0`。既存の browser/PocketIC install を
  そのまま使用。
- `zkp-plonky3-application` / `zkp-plonky3-application-ic` は既定 strict の
  script を呼ぶ。追加の optional env は不要。
- 新規 `ci-strict-gate-contract` job: Node、wasm-bindgen、`npm ci` を用意し
  `bash ci/test_strict_gate_contract.sh` を実行。重い build はしない。
- 既存 job の重複実行は増やしていない（Zakura は親 script 内の 1 回）。

`rustcrypto.nimble`:

- `testStrictGateContract`（contract test）
- `testZakuraExternalRuntime`（strict、description 更新）
- `testZakuraExternalRuntimeDev`（`ZAKURA_EXTERNAL_ALLOW_OPTIONAL=1`）
- `testPlonky3ApplicationWeb` / `testPlonky3ApplicationIc`（strict）
- `testGroth16Bls12381Web` を追加、`testGroth16Bls12381PrfWeb` の
  description を strict matrix に更新

## 5. 検証結果

- `bash -n`（変更した 5 script + contract test）: PASS
- `bash ci/test_strict_gate_contract.sh`: **52 checks / 0 failures / PASS**
  （2026-12-14、本 working tree）
- `.github/workflows/test.yml` / `release.yml` の YAML parse: PASS
  （`release.yml` は対象 runtime gate を呼ばないため配線変更なし）
- `nimble tasks`: 新規 task を認識（`testStrictGateContract` 等）
- `git diff --check`: PASS
- 実 runtime（すべて fresh strict）:
  - `bash ci/test_zakura_external_runtime.sh` → exit 0（§5.1）
  - `bash ci/test_plonky3_application_web.sh` → exit 0（§5.2）
  - `bash ci/test_plonky3_application_ic.sh` → exit 0（§5.2）
  - `bash ci/test_groth16_bls12381_web.sh` → exit 0（§5.2）
  - `bash ci/test_groth16_bls12381_prf_web.sh` の fresh T10 matrix は
    未実行（既存 S10b evidence を validator で確認、§5.2）

### 5.1 Zakura strict runtime（実測）

2026-12-14、`ZAKURA_EXTERNAL_ALLOW_OPTIONAL` 未設定（strict）で
`bash ci/test_zakura_external_runtime.sh /tmp/opencode/s10c/zakura-strict4`
を実行し、**exit 0 / `strict gate: PASS`** を確認した。

`runtime-summary.json`:

```json
{
  "schemaVersion": 1,
  "strict": true,
  "status": "PASS",
  "chrome": "PASS",
  "icp": "BLOCKED_KNOWN_INIT_TIMEOUT",
  "icpPrfUnit": "PASS",
  "node": "PASS",
  "wasi": "PASS",
  "nim": "PASS",
  "cAbi": "PASS",
  "p2Bench": "NOT_RUN_OPTIONAL",
  "failures": []
}
```

- `0x2_0003` ICP: canister build PASS（1,439,500 B）。runtime は
  `RetryableError: Polling has not succeeded yet` で既知の init timeout と
  判定し、`BLOCKED_KNOWN_INIT_TIMEOUT` として許可。PASS とは表示していない。
- `0x2_0004` ICP: smoke PASS。honest status 0、verifier instructions
  269,336,493、proof 2,848 B、public 68 B。wrongPublic=8、tamper=8、
  wrong circuit/version/after-release=-100、release=0。
- Node prove 44,408 ms、Chromium Worker prove 34,098 ms、Worker PRF prove
  415 ms、Worker linear memory 554,827,776 B。Node↔Worker の相互 verify は
  両方向 true。timing は smoke 1 sample であり性能 evidence ではない。
- 任意の P2 n=20 benchmark は実行せず `NOT_RUN_OPTIONAL`（必須外）。

### 5.2 P1 / BLS gate

- `ci/test_zakura_external_runtime.sh`: 上記のとおり fresh strict PASS。
- `ci/test_plonky3_application_web.sh`（fresh、`/tmp/opencode/s10c/p1web`）:
  **exit 0 / `strict gate: PASS`**。Worker の全 7 AIR と Node cross-verify、
  WASI 3 case の PASS 行、`worker-metrics.json` の必須 field を確認。
  成果物の runtime wasm は 3,291,589 B（section removal 前 4,192,862 B、
  差分 -901,273 B）。
- `ci/test_plonky3_application_ic.sh`（fresh、`/tmp/opencode/s10c/p1ic`）:
  **exit 0 / `strict gate: PASS`**。Rust/Nim 各 7 case、negative 8 種、
  warm 10 sample、install/upgrade/hash を確認。
- `ci/test_groth16_bls12381_web.sh`（fresh square、`/tmp/opencode/s10c/blsweb`）:
  **exit 0 / `strict gate: PASS`**。Chromium 158 Worker、Node/WASI + T01
  KAT、PocketIC（validProofVerified=true、261,274,810 instructions、
  malformed/tampered/wrong public 拒否）を確認。
- BLS PRF/T10 3x3 matrix は、既存 S10b の実 report
  `/tmp/opencode/s10b/03_bls_prf_web` を新しい validator に通して PASS
  することを確認した（`strict gate: PASS (strict; 3x3 matrix +
  cross-runtime evidence validated)`）。T10 の Node/Worker 各 prove が
  約 70 s 級で、matrix 9 経路と PocketIC を含む再実行は本 T-A01 の
  変更検証としては過大なため、fresh run は未実行。変更は判定ロジックのみで
  あり、既存 evidence の再生成ではない。
- 同様に、既存の S10b 実 report
  `/tmp/opencode/s10b/02_bls_web_artifacts`（square）と
  `/tmp/opencode/p1-web2`、`/tmp/opencode/s10b/07_plonky3_ic_artifacts` を
  新しい validator に通し、PASS を確認した。

## 6. 既知の未対応・境界

- `ci/test_zakura_external_runtime.sh` は artifact path が crate-local
  （`<crate>/target/...`）のため、呼び出し元の共有
  `CARGO_TARGET_DIR`（CI の `ci/test_zakura.sh` など）を `unset` する。
  これがないと CI で成果物が共有 target に移り、必須 file 欠落として
  fail closed になる（今回の CI 配線で修正）。
- T-A02 所有の `ci/test_plonky3_application.sh` は、親側に
  `wasm-bindgen` 不在時の `SKIP web-worker` と PocketIC 不在時の
  `SKIP ic-pocket-ic` 分岐を残している。workflow は両方を install するが、
  親 script 自体の strict 化は T-A02 の担当。T-A01 は子 script と workflow
  配線までを保証する。
- strict は Playwright/Chromium と PocketIC の実在を要求する。ローカルで
  これらがない場合は `*_ALLOW_OPTIONAL=1` を明示する。PR/最終検証では
  使用しない。
- shell-level の per-child timeout は既定 0（無効）。CI の job
  `timeout-minutes` が上限として機能する。ICP は `0x2_0003` の承認済み
  例外判定のため 900 s の wall-clock limit を持つ。timeout は失敗として
  伝播する（contract test で確認）。
- `0x2_0003` ICP が将来 PASS した場合は `UNEXPECTED_PASS` と記録する。
  ADR-0125 の代表 target 変更は maintainer 判断であり、本 gate は自動で
  PASS 扱いに昇格しない。
- P2 n=20 benchmark、external-git consumer、PocketIC mainnet、mobile は
  引き続き必須外。実測値を PASS の代用にしない。
- contract test の正常系は validator の正常系であり、暗号学的な実 proof の
  正常性は含まない。実 proof は §5 の実 runtime と既存の S01–S09 回帰で
  確認する。
- test-only hook `CI_STRICT_GATE_CONTRACT_ONLY` は通常実行では無効。
  CI・Nimble・ドキュメントの通常コマンドに含めない。
