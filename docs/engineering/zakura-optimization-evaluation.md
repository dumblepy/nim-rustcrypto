# Zakura T11 最適化比較評価（Native parallel / orbits / Udon / Bento）

Status: **T11 ローカル測定・評価完了（2026-12-16）**。本評価は実験的 Zakura/Pasta
profile の採否判断用 evidence であり、本番性能保証・独立監査・production approval ではない。
`experimental / production-blocked` を維持する。

- 対象: Issue #122（追加実装指示書 T11a–T11c）
- 基準 HEAD: `efbaa2b72925fc1f0b57e94dd30e5a69a63e1424`
- `Cargo.lock` SHA-256: `ce5294a24ee26542237bd73cee6ed75d74b672d1e7bba29a43df2a19ddc6f672`
- 生データ: [`zakura-optimization-evaluation.jsonl`](zakura-optimization-evaluation.jsonl)
  （88 records、strict JSONL）
- 再現 script: [`ci/bench_zakura_optimization.sh`](../../ci/bench_zakura_optimization.sh)

## 1. 結論（採否）

1. **既定の再現基準は single-thread baseline を維持する。** formal 比較は
   `RAYON_NUM_THREADS=1` を single-thread control とし、runs=20 / warmup=2 で行う。
   新しい parallel API・profile・既定 feature は追加しない。
2. **重要な実測上の発見（Cargo feature graph）:** 現行 `Cargo.toml` の native target は
   `zakura-halo2-proofs` に `multicore` を、`halo2-axiom` に `multicore` を
   target 条件付きで有効化している。そのため **Native の既定 build（`--features zakura`）は
   single-thread ではなく、rayon global pool（この 8 vCPU host では main + 8 worker =
   観測最大 9 OS threads）で並列実行される**。`RAYON_NUM_THREADS=1` のとき観測最大 2 threads
   （main + 1 worker）となる。本 T11 の許可ファイル範囲では `Cargo.toml` を変更していない。
   厳密に「Native の既定を single-thread」にしたい場合は、別 follow-up で native の
   `multicore` 依存 feature を明示 opt-in へ隔離する必要がある。それまでは
   `RAYON_NUM_THREADS=1` が single-thread 再現 control であり、既定 Native は実質 parallel である。
3. **Native parallel / MT:** 現状の upstream multicore build を変更・拡張しない。
   本評価では新規の並列化機構や thread pool 制御を追加しない。測定上は thread 数増加で
   prove が短縮した（cubic k=8 p50: 1t 60.958 ms → 2t 47.082 ms → 4t 38.008 ms →
   default 29.947 ms）が、これは既存 native multicore の挙動確認であり、新機能採用ではない。
   安全性・決定的検証は同一 digests / 同一 proof size / 正負検証で確認した。
4. **`zakura-orbits-experimental` は既定に採用しない（opt-in のまま）。**
   今回の cubic / range-u64 k=8 では baseline に対する一貫した速度向上は得られなかった
   （default: cubic prove p50 30.786 ms vs baseline 29.947 ms、verify 2.164 vs 2.068 ms；
   range-u64 prove 36.316 vs 29.985 ms、verify 3.046 vs 2.193 ms）。prepared zero-check は
   k=8..12 で armed、k=13..15 で declined を実測し、capability probe と正負・identity・
   verify-only closure は成立したが、既定変更には速度利益・再現性・ADR 根拠が不足する。
5. **Udon / Bento は既定 proof engine に採用しない。** `zakura-udon-experimental` /
   `zakura-bento-poc` は既存 PoC のまま opt-in 隔離を維持する。Native と wasm32-wasip1
   (Wasmer 7.6.0) の双方で Udon 539 checks / 0 failures、Bento layout smoke を確認したが、
   これらは単体フィールド/FFT/MSM/Pod layout の smoke であり end-to-end proof の速度向上ではない。
   `zakura-halo2-proofs` / proof engine / C ABI / Nim API へ強制統合しない。

## 2. 実行環境・toolchain・制約

- Host: Linux `7.0.0-42-generic` x86_64 container（Ubuntu glibc 2.43）、AMD EPYC Processor
  (KVM), 8 vCPU / 8 core / 1 thread per core、L3 8 MiB。
- Toolchain: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`、`cargo 1.99.1 (5f94df478 2026-08-27)`、
  targets: `x86_64-unknown-linux-gnu`, `wasm32-wasip1`, `wasm32-unknown-unknown`。
- WASI runner: Wasmer `7.6.0`（`/tmp/opencode/wasmer-extract/bin/wasmer`）。
- Release profile、`--locked`、`ZAKURA_MATRIX_RUNS=20` / `ZAKURA_MATRIX_WARMUP=2`。
- CPU pinning・周波数固定・他コンテナ負荷からの隔離なし。共有コンテナ上の単発 session 計測で
  あり、p50/p95 は参考値。最終計測は他プロセスの負荷が比較的低い時に行ったが、前後 run では
  p50 が数倍変動した（交絡あり）。数値を安定 SLA として扱わない。
- `rustfmt` component は固定 toolchain に未導入のため format check は未実行（手動確認のみ）。
- 本評価で `Cargo.toml` / `Cargo.lock` は未変更、依存追加なし。既存 example / feature のみ使用。
- 計測時 worktree には他 T01–T12 作業の変更が含まれる（HEAD は上記基準 commit）。

## 3. 再現コマンド

repo root から直接実行する:

```bash
cd /application
bash -n ci/bench_zakura_optimization.sh
bash ci/bench_zakura_optimization.sh
# 出力先と件数の上書き例
ZAKURA_OPT_OUT=/tmp/zakura-opt.jsonl ZAKURA_OPT_RUNS=20 ZAKURA_OPT_WARMUP=2 \
  bash ci/bench_zakura_optimization.sh
```

script は tool 欠落・build/run 失敗・evidence 欠落・想定外の forced-multicore wasm build 成功で
即 nonzero 終了する。実行内容:

- feature graph を native / wasm32-wasip1 / wasm32-unknown-unknown で取得し、
  expected feature の有無を検証。
- matrix example を `zakura` と `zakura-orbits-experimental` で build し、各 mode の
  JSONL を取得。formal mode は `ZAKURA_MATRIX_KS=8`,
  `ZAKURA_MATRIX_MERKLE_KS=`, `ZAKURA_MATRIX_ARB_MERKLE_KS=`,
  `ZAKURA_MATRIX_INTERLEAVE_KS=8`, `ZAKURA_MATRIX_SKIP_AUX=1`,
  `ZAKURA_MATRIX_RUNS=20`, `ZAKURA_MATRIX_WARMUP=2`。
- `RAYON_NUM_THREADS` を `1`, `2`, `4`, unset(default) にした baseline と、
  `zakura-orbits-experimental` の default / `1` を計測。`/proc/<pid>/task` を 10 ms 間隔で
  サンプルし観測最大 OS thread 数を記録。
- `ZAKURA_MATRIX_ZERO_CHECK_KS` / `ZAKURA_MATRIX_RESOURCE_PROBE=1` で capability と
  resource limit を probe（runs=1 / warmup=1、timing sample ではない）。
- Udon/Bento の Native と wasm32-wasip1 build / Wasmer 実行。
- `zakura-orbits-experimental` の wasm32-wasip1 / wasm32-unknown-unknown serial check と、
  `--features zakura,zakura-halo2-proofs/multicore` の wasm32-wasip1 build が失敗することの確認。

個別実行例:

```bash
cd /application/rustcrypto-ffi
cargo tree --locked --no-default-features --features zakura \
  -e features -f "{p} [{f}]" --prefix none
cargo tree --locked --no-default-features --features zakura \
  --target wasm32-wasip1 -e features -f "{p} [{f}]" --prefix none

cargo build --locked --release --no-default-features --features zakura \
  --example zakura_matrix_bench
env -u RAYON_NUM_THREADS \
  ZAKURA_MATRIX_RUNS=20 ZAKURA_MATRIX_WARMUP=2 ZAKURA_MATRIX_WARM_RUNS=1 \
  ZAKURA_MATRIX_KS=8 ZAKURA_MATRIX_MERKLE_KS= ZAKURA_MATRIX_ARB_MERKLE_KS= \
  ZAKURA_MATRIX_INTERLEAVE_KS=8 ZAKURA_MATRIX_MAX_PREPARES=128 \
  ZAKURA_MATRIX_SKIP_AUX=1 ZAKURA_MATRIX_JSONL=/tmp/zakura-matrix.jsonl \
  target/release/examples/zakura_matrix_bench

# orbits capability (k=8..15) / baseline capability
cargo build --locked --release --no-default-features \
  --features zakura-orbits-experimental --example zakura_matrix_bench
env -u RAYON_NUM_THREADS \
  ZAKURA_MATRIX_RUNS=1 ZAKURA_MATRIX_WARMUP=1 ZAKURA_MATRIX_WARM_RUNS=1 \
  ZAKURA_MATRIX_KS=8 ZAKURA_MATRIX_MERKLE_KS= ZAKURA_MATRIX_ARB_MERKLE_KS= \
  ZAKURA_MATRIX_INTERLEAVE_KS=8 ZAKURA_MATRIX_MAX_PREPARES=128 \
  ZAKURA_MATRIX_SKIP_AUX=1 ZAKURA_MATRIX_RESOURCE_PROBE=1 \
  ZAKURA_MATRIX_ZERO_CHECK_KS=8,9,10,11,12,13,14,15 \
  ZAKURA_MATRIX_JSONL=/tmp/zakura-orbits-probe.jsonl \
  target/release/examples/zakura_matrix_bench

# PoC Native / WASI
cargo run --locked --release --no-default-features \
  --features zakura-udon-experimental --example zakura_udon_poc
cargo run --locked --release --no-default-features \
  --features zakura-bento-poc --example zakura_bento_poc
cargo build --locked --release --target wasm32-wasip1 --no-default-features \
  --features zakura-udon-experimental --example zakura_udon_poc
wasmer run target/wasm32-wasip1/release/examples/zakura_udon_poc.wasm
cargo build --locked --release --target wasm32-wasip1 --no-default-features \
  --features zakura-bento-poc --example zakura_bento_poc
wasmer run target/wasm32-wasip1/release/examples/zakura_bento_poc.wasm
```

## 4. Feature graph / target / thread 挙動

`cargo tree -e features -f "{p} [{f}]"` の実測:

| target / build | `zakura-halo2-proofs` | `zakura-pasta-curves` | `maybe-rayon` / `rayon` | 実行 model |
|---|---|---|---|---|
| native `--features zakura` | `[batch,multicore]` | `[...multicore...]` | `[rayon,threads]` / `rayon v1.12.0` | rayon global pool、既定 = host CPU 数 |
| native `--features zakura-orbits-experimental` | `[batch,multicore,orbits]` | `[...multicore,orbits...]` | `[rayon,threads]` / `rayon v1.12.0` | 同上 + upstream orbits / prepared zero-check |
| wasm32-wasip1 `--features zakura` | `[batch]` | `[...glv, no multicore...]` | `[]` / なし | serial、thread なし |
| wasm32-wasip1 `--features zakura-orbits-experimental` | `[batch,orbits]` | `[...glv,orbits...]` | `[]` / なし | serial build 可、thread/JS なし |
| wasm32-unknown-unknown `--features zakura` | `[batch]` | `[...glv, no multicore...]` | `[]` / なし | serial、build/link 用 |

- Native の parallel は wrapper 独自 thread pool ではなく、upstream
  `zakura-halo2-proofs` / `zakura-pasta-curves` の `maybe-rayon`（feature `threads`）→
  rayon global pool による。`RAYON_NUM_THREADS` で worker 数を制御でき、観測最大 OS threads は
  default 9（main + 8 worker）、`RAYON_NUM_THREADS=1` で 2、`2` で 3、`4` で 5 だった。
- `prepare` / `prove` / `verify` の公開 Rust API は同期 API のままで、内部の並列化は
  upstream multicore feature に従う。`prepare` は wrapper から
  `Params::prepare_zero_checks()` を呼ぶ。
- upstream `PREPARED_MSM_MAX_THREADS = 8`（orbits 時、8 threads 以下でのみ prepared
  zero-check 経路を使用）。本 host の default は 8 worker で gate 内。
- WASI/Bare は `Cargo.toml` の target 別依存により `multicore` / `maybe-rayon/threads` を
  有効化しない。`--features zakura,zakura-halo2-proofs/multicore` を wasm32-wasip1 に強制した
  build は失敗した（実測 error: `cannot find function current_num_threads in crate maybe_rayon`、
  `no method named par_chunks_mut ...` 等。wasm32 without atomics では maybe-rayon が serial
  facade になり、upstream multicore 呼び出しと不整合）。WASI threads / JS は新設していない。

## 5. 測定結果（formal, runs=20 / warmup=2）

すべて同一 process 内の warm prove/verify、`k=8`、1 proof ごとに verify 成功を確認。
表の値は ms（p50 / p95）。proof size は全 mode・全 feature で一定。

### 5.1 Native baseline（`--features zakura`）

| mode | `RAYON_NUM_THREADS` | 観測最大 threads | circuit | prove p50 / p95 | verify p50 / p95 | proof B |
|---|---:|---:|---|---:|---:|---:|
| base_1t | 1 | 2 | cubic | 60.958 / 73.576 | 4.229 / 5.133 | 1440 |
| base_1t | 1 | 2 | range-u64 | 60.147 / 67.526 | 4.516 / 8.666 | 1664 |
| base_2t | 2 | 3 | cubic | 47.082 / 65.273 | 2.802 / 4.907 | 1440 |
| base_2t | 2 | 3 | range-u64 | 43.181 / 77.292 | 3.454 / 7.321 | 1664 |
| base_4t | 4 | 5 | cubic | 38.008 / 51.180 | 3.053 / 7.338 | 1440 |
| base_4t | 4 | 5 | range-u64 | 36.774 / 52.542 | 2.346 / 4.943 | 1664 |
| base_default | unset (8) | 9 | cubic | 29.947 / 36.877 | 2.068 / 3.300 | 1440 |
| base_default | unset (8) | 9 | range-u64 | 29.985 / 42.834 | 2.193 / 5.995 | 1664 |

注: 上記は最終 run。共有 host 負荷により前 run では 1t cubic prove p50 が 102 ms 程度まで
振れた。thread 数増加の方向は一致したが、個別値は単発 session の観測である。

### 5.2 orbits（`--features zakura-orbits-experimental`）

| mode | `RAYON_NUM_THREADS` | 観測最大 threads | circuit | prove p50 / p95 | verify p50 / p95 | proof B |
|---|---:|---:|---|---:|---:|---:|
| orbits_default | unset (8) | 9 | cubic | 30.786 / 49.530 | 2.164 / 7.932 | 1440 |
| orbits_default | unset (8) | 9 | range-u64 | 36.316 / 51.141 | 3.046 / 7.317 | 1664 |
| orbits_1t | 1 | 2 | cubic | 63.601 / 87.498 | 4.813 / 6.462 | 1440 |
| orbits_1t | 1 | 2 | range-u64 | 64.178 / 80.226 | 4.605 / 9.276 | 1664 |

baseline と比べて cubic / range-u64 k=8 で明確な短縮はなく、verify でも向上は観測されなかった
（upstream の prepared zero-check は準備コストが数百 ms〜数十 MiB 規模で、Orchard 型 k=11 や
batch verification で効果が出る設計だが、本 T11 formal は k=8 代表回路のみ。k=11/12 の
end-to-end profiling は未実施なので速度向上も否定も主張しない）。

### 5.3 不正 proof / 負例（tampered last byte, k=8 cubic）

すべての mode で 20 回中 0 回 accept（`verify_observed_accepts=0`）、`verify` は reject。

| mode | verify(reject) p50 / p95 ms | accept / runs |
|---|---:|---:|
| base_1t | 4.893 / 7.191 | 0 / 20 |
| base_2t | 2.936 / 5.099 | 0 / 20 |
| base_4t | 2.061 / 6.690 | 0 / 20 |
| base_default | 2.833 / 8.909 | 0 / 20 |
| orbits_default | 3.823 / 8.075 | 0 / 20 |
| orbits_1t | 3.917 / 4.442 | 0 / 20 |

### 5.4 prepared zero-check capability（`prepare_zero_checks`）

probe は runs=1 / warmup=1（timing sample ではない）。各 handle で 1 回目と 2 回目（cache 済み）
が同じ結果を返すことを確認。

| k | baseline (`zakura`) | orbits (`zakura-orbits-experimental`) | orbits probe prepare ms（参考） |
|---:|---|---|---:|
| 8 | false | true | 7.476 |
| 9 | — | true | 222.011 |
| 10 | — | true | 305.121 |
| 11 | — | true | 391.023 |
| 12 | — | true | 706.172 |
| 13 | false | false | 1124.386 |
| 14 | — | false | 2151.601 |
| 15 | — | false | 4599.604 |

- feature off の baseline は k=8,13 で false（upstream の documented no-op）。
- orbits は Pasta の table-footprint budget により **k<=12 で armed、k>=13 で declined**。
- `--features zakura-orbits-experimental` では wrapper の `prepare()` が
  `params.prepare_zero_checks()` を自動で呼ぶため、prepared zero-check を有効にした
  `prepare` が行われる。runtime の disable switch は wrapper API に存在しない。
  比較上の「disabled」は feature off baseline と capability probe false に対応する。

### 5.5 resource limit probe（baseline / orbits 両方）

runs=1 の probe で以下を確認（両 feature で同一）:

- witness cap `MAX_WITNESS_LEN = 1048576` bytes: `MAX_WITNESS_LEN + 1` の witness は
  `ZakuraError::ResourceLimit` で拒否。
- handle cap `MAX_HANDLES = 64`: 64 handles 保持後に 65 個目の `prepare` が
  `ZakuraError::ResourceLimit`。64 個すべて `release` 成功。
- 既存 Rust suite の `handle_reservation_bounds_release_unwind_and_poison`、
  `params_cache_evicts_*`、`witness_zeroization_*` も PASS。

## 6. 正負・identity・entropy・verify-only closure

### 6.1 Rust unit / negative / entropy / resource tests

```bash
cd /application/rustcrypto-ffi
cargo test --locked --release --no-default-features --features zakura --lib zakura::
cargo test --locked --release --no-default-features \
  --features zakura-orbits-experimental --lib zakura::
RAYON_NUM_THREADS=1 cargo test --locked --release --no-default-features \
  --features zakura-orbits-experimental --lib zakura::
```

結果:

- baseline: **99 passed; 0 failed; 25 filtered**（3.37 s）
- orbits default: **99 passed; 0 failed; 25 filtered**（2.74 s）
- orbits `RAYON_NUM_THREADS=1`: **99 passed; 0 failed; 25 filtered**（7.30 s）

含まれる主な確認: 全 built-in circuit の positive、tampered proof/instance/wrong metadata の
negative、external circuit descriptor mismatch、pinned VK digest、
`prepared_zero_check_is_a_bounded_capability_probe`、witness zeroization、
params cache identity/eviction/concurrency、handle reservation/poison、resource bounds、
entropy failure。entropy failure は test-only の one-shot failure injection で
`ZakuraError::RandomFailed`（C status `RUSTCRYPTO_ERR_RANDOM_FAILED`）となり固定 seed へ
fallback しないことを確認し、`external_entropy_failure_is_fail_closed` でも external
prover が同様に fail closed になる。

### 6.2 pinned identity / cross-process / cross-feature

digest は script の全 formal mode で同一だった:

- params digest（cubic / range-u64 共通、k=8）:
  `d8f7f29d5d81a0195cbbb72ac40cad4bdd4e2a501d946635d2e986603c676f64`
- VK digest cubic k=8:
  `0b2bc6d0df84f81d43119bac6dffcbd04ce591bce171bafaccf7ad6fc39bfcd9`
- VK digest range-u64 k=8:
  `75174196b3959cb31afc3e732524f92669f7a3efeb30e2057b2b2b3f343e1a1b`
- proof bytes: cubic 1440 B、range-u64 1664 B（全 mode / 両 feature で同一長）。

さらに既存 `zakura_identity_probe` を baseline と orbits の両 binary で別プロセス実行し、
emit → fresh-process verify を確認した:

```bash
cd /application/rustcrypto-ffi
tmp="$(mktemp -d /tmp/opencode/identity-orbits.XXXXXX)"
cargo build --locked --release --no-default-features --features zakura \
  --example zakura_identity_probe
cp target/release/examples/zakura_identity_probe "$tmp/probe_base"
cargo build --locked --release --no-default-features \
  --features zakura-orbits-experimental --example zakura_identity_probe
cp target/release/examples/zakura_identity_probe "$tmp/probe_orbits"
"$tmp/probe_base" emit "$tmp/art_base"
"$tmp/probe_base" verify "$tmp/art_base"
"$tmp/probe_orbits" emit "$tmp/art_orbits"
"$tmp/probe_orbits" verify "$tmp/art_orbits"
"$tmp/probe_orbits" verify "$tmp/art_base"
"$tmp/probe_base" verify "$tmp/art_orbits"
cmp "$tmp/art_base/cubic.vkdigest" "$tmp/art_orbits/cubic.vkdigest"
cmp "$tmp/art_base/cubic.paramsdigest" "$tmp/art_orbits/cubic.paramsdigest"
```

確認結果:

- baseline emit/verify: cubic / range-u64 とも `ok`
- orbits emit/verify: cubic / range-u64 とも `ok`
- baseline 生成の proof/instances を orbits binary が verify: `ok`
- orbits 生成の proof/instances を baseline binary が verify: `ok`
- instances / vkdigest / paramsdigest / params.artifact は baseline と orbits で byte 一致。
  proof 自体は prover の blinding randomness により byte 一致しない（正常）。

### 6.3 verify-only closure

- `zakura-verify-only` unit:
  `cargo test --locked --release --no-default-features --features zakura-verify-only --lib zakura::ffi::tests::verify_only_capabilities_and_prove_rejection`
  → 1 passed。
- orbits 併用 verify-only unit:
  `--features zakura-verify-only,zakura-orbits-experimental` の同 test → 1 passed。
- orbits 併用 verify-only archive closure:

  ```bash
  cd /application/rustcrypto-ffi
  tmp="$(mktemp -d /tmp/opencode/vo-orbits.XXXXXX)"
  cargo build --locked --release --lib \
    --features full,zakura-verify-only,zakura-orbits-experimental
  python3 tools/build_archives.py --target linux-x86_64 --profile release \
    --profile-label zakura-verify-only --staging target/release/librust_crypto_ffi.a \
    --output "$tmp/dist"
  python3 ../ci/wasm/verify_only_policy.py --profile zakura-verify-only \
    --manifest "$tmp/dist/manifest.json" --nm "$(command -v nm)"
  if nm -g "$tmp/dist/librust_crypto_ffi_zakura.a" |
    awk '$1 != "U" && NF >= 2 { print $NF }' | sort -u |
    grep -E 'create_proof|keygen_pk|Prover|prover'; then
    echo "forbidden prover symbol found" >&2
    exit 1
  fi
  ```

  実行結果: `verify-only policy PASS`、archive `librust_crypto_ffi_zakura.a` =
  344,898 bytes、defined global symbols = 135、`create_proof` / `keygen_pk` /
  `Prover` / `prover` の defined symbol なし。
- WASI/Bare の既存 verify-only 契約や archive 分割は本変更で触れていない。
  `docs/engineering/zakura-evidence-122.md` の既存 baseline closure 記録を維持する。

## 7. Udon / Bento PoC 結果（Native / wasm32-wasip1）

これらは **smoke / PoC microbenchmark**（warmup 2, runs 7、Udon は `SerialExecutor`）であり、
end-to-end proof benchmark ではない。proof engine へは未統合。

### Udon

- Native: `cargo run --locked --release --no-default-features --features zakura-udon-experimental --example zakura_udon_poc`
  → **539 checks, 0 failures**（Fp/Fq field 98、FFT 8/16/64 の upstream KAT・Horner・inverse、
  MSM 5 cases の upstream KAT・独立 accumulation）。
- WASI: wasm32-wasip1 build → Wasmer 7.6.0 実行 → **539 checks, 0 failures**。
  wasm size **1,209,787 bytes**。
- 参考 microbench（median µs、runs=7）:

| case | Native median µs | WASI median µs |
|---|---:|---:|
| Fp mixed 4-op loop (1000 iter) | 39.674 | 248.643 |
| Fq mixed 4-op loop (1000 iter) | 42.689 | 205.822 |
| Fp FFT n=8 / 16 / 64 | 1.002 / 1.764 / 6.742 | 2.205 / 4.599 / 27.571 |
| Pallas MSM n=1 / 2 / 4 / 8 | 1.783 / 2.886 / 3.206 / 7.273 | 3.266 / 9.298 / 8.205 / 30.867 |
| Pallas MSM n=6 (large scalar) | 62.185 | 461.877 |

### Bento

- Native: `cargo run ... --features zakura-bento-poc --example zakura_bento_poc`
  → `Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK`
- WASI: wasm32-wasip1 build → Wasmer 7.6.0 実行で同一出力。wasm size **72,720 bytes**。
- Bento は Udon Fp の 32-byte little-endian stored limb layout と aligned static view の PoC で、
  VK/PK artifact 形式でも proof engine 統合でもない。

## 8. 制限・非主張（limitations / non-claims）

- **測定範囲**: formal E2E は Native の cubic k=8 と range-u64 k=8 のみ。Merkle、k>8 の
  proof timing、batch verification、Orchard 型 circuit、external composite の T11 再計測は
  未実施。k=8 の結果を他 k/他 circuit へ一般化しない。
- **PoC は E2E ではない**: Udon/Bento の数値は単体演算の smoke であり、proof 生成/検証の
  速度向上や proof/key artifact の改善を示さない。Udon は variable-time であり secret 入力の
  定数時間性を主張しない。
- **Native 既定の並列性**: 現行 native build は既に multicore/rayon を含む。本評価は
  Cargo.toml を変更せず現状を測定・記録したもので、strict single-thread default は別 follow-up
  の設定変更を要する。本評価の `base_1t` / `orbits_1t` は `RAYON_NUM_THREADS=1` による control。
- **WASI/JS/threads**: WASI は wasm32-wasip1 + Wasmer 7.6.0 の serial 実行のみ。
  wasm32-wasip1 の orbits serial build check、wasm32-unknown-unknown は build-only check であり、
  実行・Browser・Worker・SharedArrayBuffer・Node/JS・ICP/PocketIC・mobile の性能/実行保証ではない。
  WASI threads/JS は新設していない。
- **PoC の WASI 実行**は Wasmer 7.6.0 のコンテナ内実行であり、WASI linear memory や
  Wasmer RSS の詳細計測は行っていない。Bento/Udon の WASI 数値を production SLO にしない。
- **ノイズ**: CPU pinning・隔離・複数 host なし。共有コンテナ負荷で p95 と前後 run の p50 は
  変動しうる。最終 run の数値も再現可能な傾向の一部であり、保証値ではない。
- **orbits の採否**: prepared zero-check は capability（k<=12）と closure を確認したが、
  k=8 の E2E で利益なし。upstream が主張する k=11 前後/batch の利益は本評価では未検証であり、
  採用根拠にしない。
- **entropy**: failure injection は test-only 経路で確認した。本番 OS entropy の故障注入や
  外部監査は未実施。
- **production**: 本結果はローカル Gate evidence の一部であり、独立監査・第三者検証・
  production approval・本番性能保証ではない。`experimental / production-blocked` を維持する。

## 9. 現行ポインタ（T17/T18/ADR-0129、2026-12-16）

§1–§8 は T11（基準 `efbaa2b`）の履歴データであり、数値・採否の記述は上書きしない。
後続 T17/T18 で確定した現行の位置付けは以下を正本とする。

- **Native default multicore 維持（T17）**: T11 が観測した既存 Native multicore / rayon
  global pool を現行既定として維持する。恒久的な feature/profile 分離や Cargo.toml/Cargo.lock
  変更は行わず、single-worker control は別 process の `RAYON_NUM_THREADS=1`（2/4-worker
  control も同様）、WASI は serial、Bare は build/link-only とする。T17 実測は
  1/2/4/default の観測 OS threads 2/3/5/9、p50/p95、cross-mode interop 両方向、digest/proof
  bytes 一致を記録した
  （[`zakura-native-execution-modes.md`](zakura-native-execution-modes.md) / `.jsonl`）。
  strict serial Native は CLI 選択不可で一時検証のみとし、製品経路にしない。
- **orbits は opt-in 維持・既定不採用（T11/T17/T18）**: prepared zero-check は
  baseline 無効、orbits で k=11/12 armed・k=13/14 declined。k=8 formal と k=11–13 smoke の
  範囲で一貫した利益がなく、k=14 external は feature forwarding なし + k>=13 decline で
  E2E 対象外。既定採用しない。
- **k=14 heavy external profile の T18 評価（ADR-0129）**: `0x2_0002` / `0x2_0003` の
  phase 分解、CircuitGates/CircuitCost（gates 16/17、constraints 41/42、max_rows
  2,624/2,706）、MockProver min feasible k=12（既存 `min_k=14` 契約は不変）、
  Native default multicore formal candidate の prove p50/p95 1,396/1,849 ms・1,556/1,784 ms
  （T08 1-worker baseline 7,122/7,713 ms・7,767/8,474 ms）を
  [`zakura-profiling-optimization-122.md`](zakura-profiling-optimization-122.md) に記録し、
  重い opt-in profile として維持・5s 参考値超過理由・採否・将来課題を
  [`ADR-0129`](../adr/ADR-0129-zakura-highload-optin-profile.md) に記録した。
  5s warm p95 は SLO ではなく、WASI/single-worker では超過する。k 契約・回路構造・
  ID/digest/fixture は変更しない。
- **Udon/Bento 隔離維持**: 両者とも PoC 隔離のまま proof engine に統合せず、単体演算値を
  E2E proof 速度向上として扱わない。T18c matrix は profiling smoke（runs=3/warmup=1）であり、
  formal 採用判断には T11/T17/T18d の正式比較を用いる。
- **非主張**: 既存 benchmark JSONL（`zakura-optimization-evaluation.jsonl` 等）は revision/date
  付き履歴として保持し、production SLO・第三者監査・production approval ではない。
  `experimental / production-blocked` を維持する。
