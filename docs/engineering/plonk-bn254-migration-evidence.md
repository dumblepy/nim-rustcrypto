# PLONK/BN254（genshi KZG）廃止・Pasta IPA / Goldilocks FRI 移行 evidence（#120）

# PLONK 移行の検証

旧 BN254 backend は 0.4.0 で削除済み。以下は移行例の検証時点の記録であり、現行 HEAD の PASS を保証しない。
旧調査・旧 revision の経緯は [整理前の記録](https://github.com/dumblepy/nim-rustcrypto/blob/129c1ddc1e2452efe2ff759bfdbbc36b8484af47/docs/engineering/plonk-bn254-migration-evidence.md) を参照する。

## 7. 2026-12-18 再監査 T09–T14 実装・検証結果（現行最終）

基準: HEAD `c06c3d4da53baad35cbb3c4b839d82d5bb97649a` + 未コミット作業ツリー（AGENTS.md
により git add/commit なし）。環境・toolchain は §6.1 と同じ（Rust/Cargo 1.99.1、Nim 2.2.12、
WASI SDK 35.0+m / LLVM 23.1.6、Wasmer 7.6.0、Ubuntu x86_64）。Cargo.lock SHA-256:
core `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`、
IPA example `9d77394b693fee6d5bc4f3975e4cfb0dc599356e7753089387f06e344f1115c0`、
Plonky3 example `340acda92684921067aa055efe634c78a3e3c83a6883fa4c22c140f5f7354ff1`。

### 7.1 T09: FRI AIR (11,1)/(12,1)/(13,1) Native↔WASI fresh proof exchange

- Driver: `tests/interop/plonk_bn254_migration_fri_interop.nim`。producer は 3 AIR の fresh
  CSPRNG proof を生成し、`add/mul_add/u128` の public-only proof/public + `metadata.txt`
  （origin/profile/air_id/revision/descriptor_digest/bytes/sha256/case_count/exit_status）を
  exchange へ出力。verifier は別 target/別 profile（`plonky3-app-verify-only`）で独立 pin・
  独立 expected public・metadata/checksum を検査。witness はメモリ内のみで非出力。
- 正負: 両方向で 3 AIR の fresh proof を検証。proof tamper/truncation/trailing/oversize、
  wrong expected public、wrong profile/revision/AIR/descriptor、ARM mix、旧 RCPLK1/IPA
  wire 混用を拒否。structured inventory case=9、prove/setup/secret RNG 非混入を確認。
- 実行結果:
  - `bash ci/test_proof_interop.sh --profile plonk-bn254-migration-fri` → exit 0
    `PASS proof interop profile=plonk-bn254-migration-fri cases=9 native->wasi=9 wasi->native=9 fresh_proofs_per_direction=3`
  - `bash ci/test_proof_interop.sh --contract-selftest` → PASS
  - `ci/test_proof_interop.sh --profile all` への profile 追加済み（全 profile 一括再実行は
    T14b の #120 対象外。既存 #121 full gate と個別 profile を回帰確認）。

### 7.2 T10: FRI verify-only S1/S2 + public-only fixture/pin

- Fixture: `tests/fixtures/plonk_bn254_migration/fri/`（manifest sha256
  `a3d119e5ee0deff033546eaf7930848a0e99725710ddf1a3dfdb4e112392e89b`、revision
  `plonk-bn254-migration-fri-fixtures-v1`、13 files = manifest + 3×(proof/public/descriptor/
  descriptor.sha256)）。witness/PK/secret/legacy bytes を非包含。generator:
  `examples/plonky3-external-air/examples/export_plonk_bn254_migration_fixture.rs`。
- Reviewed descriptor pins（`plonk_bn254_migration_fri_pin.nim` / manifest）:
  - add (11,1): descriptor 261 B sha256 `7662a223aaf53cdc2e476256d2da4e5bea6ad3ba4aa40df4912a7ec58db67771`、
    proof 142203 B sha256 `c4f345b30164cda2322702ed07db413153c32c248892f8a51c466650013b73e7`、
    public 70 B sha256 `0fbd33a8843007f0e3be1ee6ddd37769f50518b7c1c73a4c2882dec6d76c6713`
  - mul_add (12,1): descriptor 257 B sha256 `4ab3e5802e624534aa2ae189c2b918b372e8df796a8571873e9566eb51b5634d`、
    proof 169995 B sha256 `89e8b90c182e57dc506d0de04ea7e0bf1b8085a25343085ec4245a95bd0ec82c`、
    public 70 B sha256 `4300906058b204d27b2cdb70d44a95c735636b3465f3ae3eb20611cee26372ee`
  - u128 (13,1): descriptor 1102 B sha256 `d01cd8ac88b6c2a65ae55e154d8822a6c59da1678fc13b39d7b11e91134650cd`、
    proof 235531 B sha256 `474224e89e4273081775f7164e0457e8a4da24cff07010d5b6dddd7523849058`、
    public 190 B sha256 `881ef68ec08b56cb17db3d3e68e83a0d41296c84e832db84acce2b1d086156bb`
- 共通 verify-only suite: `tests/algorithm/test_plonk_bn254_migration_fri_verify_only.nim`
  （9 cases、`tests/wasi/plonk_bn254_migration_fri_verify_only_suite.nim` wrapper）。
  positive/negative は descriptor pin/schema/limit relabel、public/wrong AIR/revision、
  proof header/codec/tamper/truncation/trailing/oversize、非 canonical Goldilocks/u128 limb、
  旧 RCPLK1 VK/proof/inputs、cross-AIR 混用を含む。
- 実行結果:
  - Native: `ci/validate_test_cases.py` `cases=9` PASS、2 回反復 structured events 9 件一致、
    binary 8,534,448 B sha256 `cf08053cb2cd800eb6d998e95244d7f47c8ed25bd86138401dc2dbc9da02b47c`
  - WASI/Wasmer: `ci/test_wasi.sh` formal wrapper profile `plonky3-app-verify-only` で
    `cases=9` PASS、2 回反復一致、`random_get` import なし、wasm 5,411,880 B sha256
    `b0da707d76b47abf9949af3890abe4e175cf4df398678ca43a5165fb88377315`
  - prove capability: verify-only compile は `attempting to call undeclared routine: 'prove'`
    で fail、prover profile compile は exit 0。
  - closure: `audit_halo2_kzg_migration_fri_closure.py` は 3 targets で verify-only/prover
    feature・archive・final root closure PASS（verify-only archive roots=12、final
    required roots=9、prove/forbidden/getrandom/random_cb 不在、WASM verify-only archive
    closure PASS）。既存 Rust tests は prover 10 / verify-only 4 passed。

### 7.3 T11: FRI verify-only S3 Bare final link（link-only、未実行）

- Probe: `examples/plonky3-external-air/nim/plonk_bn254_migration_fri_bare_probe.nim`
  （AIR 11/12/13 の descriptor pin、public/proof validation、verify を独立再エンコード
  public で呼び出し、結果を戻り値へ合算）。#121 の local manifest generator/resolver/
  report/audit/closure helper を無改造で再利用。
- 実行結果:
  - `FRI_BARE_FINAL PASS`: wasm **2,492,749 B** sha256
    `7f808d791aeca66955a9dee86bfa58340002b065032eef7c451eb46a446fcebf`、manifest sha256
    `95d90f6a5cfb4cabd77472b943ea32d8d75b75f6a20950565952e5af2fbbf57f`、
    target `wasm32-unknown-unknown` / profile `plonky3-app-verify-only` / linkOrder
    `plonky3_app,common` / roots=12、required final roots=10、imports 0 / exports 2
    (`memory`, `nim_probe_plonk_bn254_migration_fri`)、defined=554 / undefined=0、
    `undefined_weak` なし、`--gc-sections` / `--strip-debug` あり、prover/secret RNG/
    genshi/KZG/未許可 imports なし、`verify_report` OK、`audit_halo2_kzg_migration_fri_bare.py`
    PASS。
  - archives: `plonky3_app` 4,289,872 B sha256
    `aa3dfa58c7c5b1ebaeb94c41472f0c8a8ecb0af46c941359ecc3af395b6021fd`、`common`
    11,724,706 B sha256 `ffa876f28f6977366632db1704d15fc5869fdd2b3dbb149977f04327aeaa9f3e`。
  - negatives: 共有 resolver 39 cases、report 15 cases、#120 専用 manifest/report
    32 negative cases（baseline positive 2 含む）すべて fail-closed PASS。
  - Bare は build/link/static validation のみで実行していない。

### 7.4 T12/T13: 比較可能な Native/WASI benchmark v2（12 records）

- 正式出力: `docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl`
  （12 records = IPA 6 + FRI 6、sha256 `2a6ee64586d603ff90596901505df0831804d467f5531ac2d26e431615638a03`）。
  旧 v1 `plonk-bn254-migration-benchmark.jsonl`（6 records）は不変（sha256
  `899cb8ef7dd415c2bf5af186196342d53aedf44c10b6d46796aa78c9ebc95a3f`）。
- 正式実行: `PLONK_BN254_BENCH_RUNS=20 PLONK_BN254_BENCH_WARMUP=2 bash ci/bench_plonk_bn254_migration.sh`
  → exit 0（約 10 分 35 秒、T12 full run）。`python3 ci/validate_plonk_bn254_bench.py
  docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl --complete-12` → PASS
  （backend 2 × target 2 × statement 3 の全 12 組、runs/warmup/cold/invalid 下限、
  p95>=p50、非負/有限、identity/fixture/descriptor pin、duplicate/missing/invalid accepted
  等の negative validator tests も PASS）。
- 計測定義: warm は setup/prepare 後 warmup>=2 + runs>=20 の valid sample を全件 proof
  検証。cold は IPA「fresh prepare_external + 初回 prove/verify」、FRI「fresh descriptor
  inspect + pin 再検証 + fresh CSPRNG prove + verifyPinned」の独立 >=20 sample（process/
  Wasmer 起動は操作 timing から除外し、cold_definition に明記）。invalid は tampered proof
  を独立 >=20 回検証し全件拒否（valid sample に混入しない）。setup/prepare/keygen/params/
  VK/PK/SRS のうち透明統計/API 非提供のものは実測または null + `na_reasons` で明示。
  peak RSS は target ごとの child whole-invocation max RSS（Native 30,576 KiB、WASI
  host 186,848 KiB 等、JSON record に scope/unit を明記）。WASI linear memory は FRI のみ
  sampled capacity を別記録。
- FRI 実測サマリ（Nim typed API layer、ms p50/p95、proof bytes は hiding randomness で範囲）:
  - native add 989.913/1579.498 prove、12.437/13.450 verify、cold prove 979.314/1561.719、
    invalid 0.228/0.287、proof 136507–145211 B、RSS 35132 KiB
  - native mul_add 1047.970/1558.365 prove、13.244/14.703 verify、cold prove
    1019.355/1545.293、invalid 0.311/0.345、proof 162347–172075 B
  - native u128 1672.802/1853.738 prove、16.976/19.031 verify、cold prove 1706.417/2823.872、
    invalid 0.530/1.001、proof 230987–239979 B
  - wasi add 1304.622/2017.345 prove、17.752/22.607 verify、cold prove 1412.848/1858.593、
    invalid 0.287/0.332、proof 135739–146075 B、wasm 5,910,174 B
  - wasi mul_add 1618.623/2585.634 prove、18.469/20.328 verify、cold prove
    1559.324/1979.645、invalid 0.275/0.313、proof 163211–171819 B、wasm 5,910,174 B
  - wasi u128 2141.504/2682.689 prove、22.651/27.086 verify、cold prove 2283.744/3055.507、
    invalid 0.432/0.529、proof 232235–239947 B、wasm 5,910,174 B
  - FRI warm p95 は全 AIR/target で 5 秒参考値以下。FRI は setup p50/p95 0.015–0.051 ms
    程度、descriptor bytes 261/257/1102、public bytes 70/70/190。
- IPA 実測サマリ（Rust example public `rust_crypto_ffi::zakura` API layer、v2 12 records 内の
  6 records; 別 layer のため FRI と直接同等比較しない）: warm prove p50/p95 は native add
  69.543/74.618、mul_add 75.219/82.653、u128 296.560/337.953、wasi add 326.957/372.440、
  mul_add 329.756/432.059、u128 1355.035/1998.351 ms；invalid rejection p50 約 3.9–51.5 ms、
  proof 1760/2016/8064 B、params artifact 16516/16516/32900 B、RSS native 14752 KiB /
  wasi 186848 KiB（scope 詳細は JSONL）。
- 精度・制限: measurement layer は IPA が Rust example 公開 API、FRI が Nim consumer typed
  API で異なる。cold は process-cold ではなく定義済み fresh-handle/fresh-inspect cold。
  FRI proof 長は CSPRNG/hiding randomness で変動。FRI security は透明 HidingFRI/Poseidon2
  の experimental/未監査パラメータで classical 128-bit target を設計目標とし、IPA の
  Pasta/Vesta IPA 古典仮定とは別物。どちらも PQ/AI-safe を主張しない。制約/rounds/query/
  security parameter は性能のため弱めていない。

### 7.5 T14b: 正規 gate・回帰・helper 実行結果

すべてローカルコンテナで実行し、ログは `/tmp/opencode/`（リポジトリ外）:

- `bash ci/test_plonk_bn254_legacy.sh`（full gate 先頭で実行）→ exit 0（legacy Rust lib 2 /
  integration 8、Nim `test_plonk` 9、fixture sha256 `568868de...`、standard 25 archives/
  129 roots に genshi/KZG/plonk symbol 不在）。
- `WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer
  bash ci/test_plonk_bn254_migration.sh` → exit 0（IPA Rust 13+5、FRI Rust 10+4、IPA
  Native/WASI consumer 265/275・verify-only 268/268、IPA Bare final 1,388,045 B、
  FRI verify-only Native/WASI 9 cases 各、T09 interop 9×両方向、FRI Bare final 2,492,749 B、
  negative 32/39/15、`PLONK_BN254_MIGRATION_GATE PASS`）。
- `nimble test -y` → exit 0（common/Native suite 全 PASS、structured events validator PASS）。
- `nimble testWasi` → exit 0（algorithm 220 cases / roots 20 cases、Wasmer 7.6.0、
  WASI SDK 35.0+m、failed 0）。
- `nimble buildWasm` → exit 0（default standard Bare probe 145,382 B、imports 0、
  exports memory+3 probes、manifest standard 25 archives/129 roots、report OK）。
- `nimble benchPlonkBn254Migration` の実体 `ci/bench_plonk_bn254_migration.sh` を T12 が
  full run 実行（上記 §7.4、exit 0・validator PASS・12 records）。旧 v1 不変。
- `bash ci/test_halo2_kzg_migration_fri.sh`（#121 共有 helper/runner 回帰）→ exit 0
  （prover/verify-only suite、interop、closure、Bare final 2,110,902 B、resolver 39/report 15）。
- `bash ci/test_halo2_kzg_migration_legacy.sh` → exit 0（lib_halo2 117、multi 1、robustness 12、
  migration 3 passed）。
- `bash ci/test_zakura_consumer.sh` → exit 0（Zakura consumer PASS）。
- `WASI_SDK_PATH=... WASMER=... bash ci/test_zakura_verifyonly.sh` → exit 0（Native/WASI
  verify-only checks=63、Bare external verify-only final link OK、closure PASS）。※未設定
  環境での初回は fail-closed toolchain 検査で失敗したため、正規固定 env を渡して再実行した。
- `python3 ci/test_validate_test_cases.py` → 10 tests OK、`python3 ci/audit_test_entrypoints.py`
  → `PASS modules=72 cases=567 entries=31`、`PYTHONPATH=ci/wasm python3 -m unittest
  test_verify_only_policy test_verify_report` → 57 tests OK、`python3 ci/test_ci_consolidation.py`
  → 15 tests OK、`python3 ci/test_contract_cleanup.py` → 7 tests OK。
- changed script `bash -n`、Python `py_compile`、`git diff --check` → すべて OK。
- 未実行/対象外: `ci/test_proof_interop.sh --profile all` の一括実行（#120 profile 単体と
  contract selftest、#121 full gate は PASS）、GitHub Actions、macOS、Browser/JS/Node/
  Web Crypto/ICP/mobile、外部監査、本番承認、公開 release。Bare Wasm は link-only で実行
  しない。

## 8. T14a: Issue/branch 要件 → evidence 対応表

| 要件 / checklist | 実装・fixture | 実行した検証（command / case / exit） | 証跡・状態 |
|---|---|---|---|
| P0 legacy opt-in 隔離、標準 build の genshi/KZG/plonk symbols 不在 | `archives.json`、`src/.../plonk*`、`tests/fixtures/plonk_bn254_v1.hex` | `ci/test_plonk_bn254_legacy.sh`: fixture sha256、Cargo tree default/full vs legacy、Rust lib 2 + integration 8、Nim 9 + compile fail、標準 25/129 roots symbol 不在、exit 0 | §2, §6, §7.5 / PASS |
| P1/P2 Zakura/Pasta IPA 3 回路 (add/mul-add/u128 conservation) | `examples/plonk-bn254-migration/src/{add,mul_add,u128_conservation,ffi}.rs`、Cargo.toml、public-only fixtures manifest | Rust prover 13 / verify-only 5、constraint-level `MockProver`、Nim Native checks=265 / WASI checks=275、verify-only 268/268、Native↔WASI fresh proofs、Bare final 1,388,045 B、exit 0 | §4.1, §6, §7.5 / PASS |
| P1 Plonky3 AIR (11,1)/(12,1)/(13,1) と Full-ZK/FRI 制約 | `examples/plonky3-external-air/src/plonk_bn254_migration.rs`、narrow AIR registry、fixtures `tests/fixtures/plonk_bn254_migration/fri/` | Rust prover 10 / verify-only 4、constraint-level negative（selector/copy/range/carry/overflow/public order/padding tamper）、Nim verify-only 9 cases Native/WASI + determinism runs=2、interop 9×両方向（fresh 3/AIR/direction）、Bare final 2,492,749 B、exit 0 | §4.2, §7.1–§7.3 / PASS |
| PLONK statement/gate/public schema、独立 public input、descriptor/circuit digest pin | docs §1/§2/§4、pin modules、fixture manifest、expected public encoder | descriptor pin 不一致/relabel/schema/limit/AIR/revision/public 改変の negative 拒否（Rust/Nim/interop/verify-only）、proof 外 expected public 供給、fixture hash/digest 照合、exit 0 | §4, §7.1–§7.2 / PASS |
| 旧 RCPLK1/BN254 proof/VK/SRS/public inputs の再利用禁止・新 profile 相互拒否 | legacy/新 example tests、interop/verify-only negative | legacy fixture 正例と新 proof 拒否、新 profile が RCPLK1 VK/proof/inputs 拒否、逆方向 legacy verifier が新 proof/instances 拒否、ARM/IPA/FRI 混用拒否 | §5, §6, §7.1–§7.2 / PASS |
| P2 KZG 維持要否 / BLS12-381 条件付き不採用 | `docs/adr/ADR-0131...`、`docs/zkp-dependencies.md` | consumer evidence なし → NOT ADOPTED / unsupported、新規依存/SRS/KZG backend なし、rollback 禁止を docs 監査 | §3, §8 / PASS（設計判断） |
| Native/WASI/Bare の正規 gate と fail-closed | `ci/test_plonk_bn254_migration.sh`、`ci/test_plonk_bn254_legacy.sh`、`ci/test_proof_interop.sh`、`ci/bench_plonk_bn254_migration.sh`、`ci/wasm/*` | 上記 §7.5 全 exit 0、toolchain/archive/fixture/manifest/checksum/zero-case/timeout/forbidden/missing negative を拒否、Bare は link/static のみ | §6, §7.5 / PASS |
| 性能・サイズ・セキュリティ evidence | `examples/.../bench`、`ci/bench_plonk_bn254_migration.sh`、`ci/validate_plonk_bn254_bench.py`、v2 JSONL | 12 records coverage（IPA 6 + FRI 6 = backend2×target2×statement3）、runs/warmup/cold/invalid >=20/>=2、all valid proofs verified、validator PASS、旧 v1 sha256 不変 | §7.4 / PASS |
| entropy/secret handling/fixture public-only | generators/exporter/preflight、Nim/Rust tests、docs | witness はメモリのみ、fixture/log/exchange に witness/PK/secret/legacy bytes なし、CSPRNG proof を毎回検証、verify-only は secret RNG/prover roots 不在、seed fallback なし。既存 crate の Miri/fuzz/zeroization 契約は #122/#128 の shared gates を維持（本 Issue で新規外部 audit は未実施） | §7.1–§7.4 / PASS（ローカル契約） |
| malformed/trailing/oversize/panic/FFI/resource | Rust legacy integration 8、Plonky3/AIR codec tests、Zakura FFI/param tests | malformed/truncated/trailing/oversize/noncanonical/null pointer/wrong count/overflow/panic containment を FFI/raw/Rust/Nim で確認。resource/limit は既存 bounded-size/alloc 上限を維持（新規 lookup backend なし） | §5–§7 / PASS |
| upstream version/license/SBOM/audit status | Cargo.lock/Cargo.toml、`docs/zkp-dependencies.md`、ADR-0131 | genshi 0.3.0 / ark BN254 0.5 / Zakura 4.0.0 / p3 0.8.0 等の既存 pin を維持し新規依存なし、upstream の独立監査未確認を捏造せず experimental/未監査を明記 | §1–§3, §8 / PASS（記録） |
| fresh consumer / local staging / #121/#122/#128 非破壊 | migration consumers、interop、`ci/test_zakura_consumer.sh`、`ci/test_halo2_kzg_migration_*`、`nimble test/testWasi/buildWasm` | consumer PASS、#121 full gate exit 0、#122 verify-only consumer checks=63 PASS、#128 `nimble test`/`testWasi`/`buildWasm` exit 0、inventory 72/567 audit PASS | §7.5 / PASS |
| 範囲外・残制限の明示 | 本 evidence / ADR / guide / branch rule | GitHub Actions、PR/merge、macOS 実機、Browser/JS/Node/Web Crypto/ICP/mobile、外部監査、本番承認、公開 release は未実施・PASS ではない。Bare 未実行。IPA/FRI の measurement layer・cold 定義・RSS scope の差を明記 | §6.5, §7.4–§7.5 / 明示 |

## 9. 2026-12-18 T09–T14 判定まとめ

- **T09 PASS:** FRI AIR (11,1)/(12,1)/(13,1) の Native↔WASI fresh proof 交換（両方向 9 cases /
  各 3 fresh proof、negative 込み）。
- **T10 PASS:** public-only fixtures/pin、verify-only Native/WASI 9 cases + determinism +
  prove 非公開 + archive/feature/root closure。
- **T11 PASS:** FRI verify-only Bare Nim final link（link-only、2,492,749 B）、resolver/report
  共有 + #120 専用 negative 32 cases。
- **T12 PASS:** FRI Native/WASI benchmark（3 AIR × 2 target、v2 JSONL 6 records）。
- **T13 PASS:** IPA benchmark cold/prepare/invalid/size/RSS/schema 補完・実測（v2 6 records）。
- **T14 PASS（ローカル）:** 全正規 gate・helper 回帰・docs 同期・最終監査完了。T06–T08 は
  T09–T14 完了により再判定 PASS、上位 P2 も充足。**experimental / 未監査 /
  production-blocked** と **BLS12-381 KZG NOT ADOPTED** を維持。外部環境・独立監査・
  本番承認・公開 release は対象外・未実施・PASS ではない。


> **0.4.0 Stage D 追記（2026-12-18、#129）:** 退役依存・feature の削除により
> `rustcrypto-ffi/Cargo.toml` / `Cargo.lock` が変化し、`examples/plonky3-external-air`
> の `DEPENDENCY_DIGEST` が更新された。これに伴い現行 FRI fixture / pin を
> exporter で再生成した（manifest sha256 `4de8ccbf...`、descriptor pins add
> `ad5dcba0...` / mul_add `7fff79ca...` / u128 `cd3a0658...`）。本文中の旧 pin・
> 旧 proof bytes・旧 benchmark JSONL は 2026-12-17 時点の historical 記録であり、
> 現行 fixture を表さない。現行値は `plonk_bn254_migration_fri_pin.nim` と
> `tests/fixtures/plonk_bn254_migration/fri/manifest.json` を参照する。
