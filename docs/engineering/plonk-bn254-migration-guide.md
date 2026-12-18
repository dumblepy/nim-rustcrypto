# PLONK/BN254（genshi KZG）外部 producer / consumer 移行ガイド（#120）

> **0.4.0 breaking cutover（#129、2026-12-18）追補:** PLONK/BN254（genshi KZG /
> `RCPLK1`）、`plonk_bn254` archive、C ABI `rustcrypto_plonk_bn254_*`、旧 feature
> `bn254-legacy` / define `rustcryptoBn254Legacy` / 旧 fetch task / asset / fixture は
> **完全削除（REMOVED）** された。§3 の旧 legacy opt-in 隔離や `test_plonk_bn254_legacy.sh`、
> 旧 `--features full,bn254-legacy` を実行する手順は **Historical / superseded** であり
> 現行手順ではない（旧 legacy fixture も tree に残らない）。現行の検証対象は Pasta /
> Zakura IPA と Goldilocks / Plonky3 Hiding FRI external AIR の移行例、および退役 API/
> feature/define/archive/ID の拒否である。現行の実行結果は
> [bn254-stage-d-evidence.md](bn254-stage-d-evidence.md) と本ガイドの移行例 evidence
> を参照する。旧 proof / VK / SRS / public input の再利用・変換・cast は禁止する。

> **experimental / 未監査 / production-blocked。** 本書が案内する Pasta / Zakura IPA と
> Goldilocks / Plonky3 Hiding FRI は未監査の experimental profile であり、独立監査・
> 本番承認・第三者 KAT は完了していない。実資産・mainnet 用途に使用しない。
> 本書は回路と proof の**再設計・再証明**を支援する設計ガイドであり、資産・note・root・
> nullifier・台帳の移行や認可判断を実装しない。

- 対象: fixed PLONKish/KZG/BN254 verifier（`genshi-core` / `genshi-math` 0.3.0、KZG
  universal SRS、Keccak transcript、`RCPLK1` v1、verifier-only）を利用している外部
  producer / verifier consumer。
- 関連: [ADR-0131](../adr/ADR-0131-plonk-bn254-genshi-kzg-abolition-pasta-fri-migration.md) /
  [ADR-0114](../adr/ADR-0114-migration-priority.md) /
  [ADR-0126](../adr/ADR-0126-nim-centered-test-platform.md) /
  [evidence](plonk-bn254-migration-evidence.md) /
  [docs/plonk-bn254.md](../plonk-bn254.md) /
  [docs/zakura.md](../zakura.md) /
  [docs/plonky3.md](../plonky3.md) /
  [Halo2 KZG migration guide](halo2-kzg-migration-guide.md) /
  [Groth16 → Plonky3 migration guide](groth16-to-plonky3-migration.md) /
  [Plonky3 application AIR spec](plonky3-application-spec.md)。

## 1. 原則（最初に読む）

1. **旧 `RCPLK1` proof を新 profile の proof として受理してはならない（MUST NOT）。**
   逆方向（新 proof を旧 legacy verifier に渡すこと）も拒否される。scheme / curve /
   field / PCS / transcript / wire / circuit identity が異なる。
2. **旧 proof / VK / SRS / params / public inputs の cast・reduce・truncate・endian 反転・
   再解釈は禁止する。** 同じ 32 bytes でも BN254 `Fr` は Pasta `Fp` でも Goldilocks `Val`
   でもない。旧 proof の検証成功は履歴互換のみであり、新規発行・支出認可・残高・
   root / nullifier の根拠にしない。旧 proof の再帰ラップで安全性は回復しない。
3. **移行は statement の再設計と再証明である。** 元の circuit source / gate / selector /
   copy constraint / public input order / range / lookup を新 profile の回路として記述し
   直し、新しい値・鍵・params・proof・fixture を生成する。genshi の selector / permutation
   commitment から回路の意味を逆算して信頼しない。
4. **trusted config と expected public inputs は verifier caller が proof 外部から供給する。**
   proof に同梱された VK / digest / profile / public 値を承認根拠にしない。
5. **BN254 へ rollback しない。** 新 profile に問題があっても新規用途・新規認可のために
   deprecated legacy BN254 へ戻さない（§9）。新 BLS12-381 KZG も本 Issue では追加しない。
6. **本番承認・監査・性能保証はまだない。** 未監査・experimental の境界を consumer の
   ドキュメントと UI でも維持する。

## 2. 旧 wire と新 wire の非互換

旧 legacy v1（詳細は [docs/plonk-bn254.md](../plonk-bn254.md)）:

| 種別 | 旧 v1 |
|---|---|
| VK | **1148 bytes**: magic `RCPLK1\0\0`（8 B）+ SRS G2 `[1]_2`（128 B）+ SRS G2 `[tau]_2`（128 B）+ `vk_len` u32 BE（4 B、必ず 880）+ genshi vk blob 880 B |
| proof | `1028 + 64 * num_t_comms` bytes。`num_t_comms` は offset 320 の u32 LE、上限 1024、trailing bytes 拒否 |
| public inputs | canonical 32-byte big-endian BN254 `Fr` の配列、最大 4096、個数は VK の `num_public_inputs` と一致必須 |
| field / PCS / transcript | BN254 `Fr` / KZG universal SRS / genshi Keccak transcript（`b"genshi_plonk"`） |
| fixture | `tests/fixtures/plonk_bn254_v1.hex`（小規模 addition: `a=3, b=5`, public `c=8`、genshi insecure test SRS、verifier-only） |

新 profile（相互互換なし）:

| 経路 | wire / identity |
|---|---|
| Pasta / Zakura IPA | compile-time `ApprovedCircuit` / `ExternalCircuitProfile`、新 circuit ID `0x2_2001`–`0x2_2003`（version 1、既存 registry と非衝突、`>= 0x10000`）、Pasta `Fp` / Vesta IPA、独立 `vk_digest` / `params_digest` pin、`prepare -> prove -> verifyPinned` |
| Goldilocks / Plonky3 AIR | application profile の consumer-owned AIR、Goldilocks / Hiding FRI、consumer-owned descriptor の source / layout / dependency digest pin、`RCP3*` envelope 系。AIR `(11,1)` / `(12,1)` / `(13,1)` |

旧 `RCPLK1` と新 profile の間に変換関数・互換 alias・fallback・自動切替は存在しない。
未知 magic / profile / circuit / AIR id / revision / `k` / digest は fail closed で拒否される。
**旧 `RCPLK1` VK / proof / public inputs を新 profile が受理しないこと、逆に新 proof を旧
legacy verifier が受理しないこと**を negative test で確認する（§10）。

## 3. legacy opt-in の削除（0.4.0 breaking cutover。以下の旧手順は Historical / superseded）

> **現行:** `plonk_bn254` archive / module / C ABI / fixture / `genshi-*` 依存と旧
> `full,bn254-legacy` / `-d:rustcryptoBn254Legacy` / `fetchRustFfiBn254Legacy` は
> 削除済みである。旧 module import は removed 診断、旧 define は warning + 明示
> compile-time error、旧 feature は unknown feature、旧 C ABI root の link は失敗する。
> 以下の旧 opt-in 記述は経緯としてのみ残す。

- 標準 default / `full` / 標準 release bundle は `plonk_bn254` archive を含まない
  （0.4.0 Stage C で除外済み、標準 bundle は 25 archives / 129 roots）。
- 旧 profile の利用は明示 legacy opt-in のみ: Cargo `full,bn254-legacy`（または
  `minimal,bn254-legacy`）、Nim `-d:rustcryptoBn254Legacy` +
  `nimble fetchRustFfiBn254Legacy`、または legacy asset。define なしの直接 import は
  compile-time fail closed、archive 欠落は link fail closed。
- opt-in 時の既存 `PlonkBn254` API / wire の意味は不変。旧 fixture
  `tests/fixtures/plonk_bn254_v1.hex` は legacy regression 用に不変で維持する。
- 新規の推奨 default build に genshi / KZG / plonk 関連 symbol が含まれてはならない
  （MUST NOT）。crate 名だけでなく到達可能な codec / verifier root・archive manifest・
  最終 link / closure を確認する（`ci/test_plonk_bn254_legacy.sh` で確認済み）。

## 4. 回路 rewrite 手順（statement / gate / public schema）

1. **旧 statement を意味として抽出する。** 旧 PLONKish の gate / selector / copy
   constraint / permutation / public input order を読み、整数制約（range / conservation /
   overflow）と field 要素を分類する。旧 fixture は小規模 addition `a=3, b=5, c=8` であり、
   range / conservation は存在しない。
2. **target profile を選ぶ。** PLONKish 構造を保つなら Pasta / Zakura IPA（P2）、
   hash-native / AIR に向くなら Goldilocks / Plonky3 Hiding FRI（P1）を評価する
   （ADR-0114）。旧 proof / VK / SRS は再利用しない。
3. **field / hash を置き換える（§5）。** BN254 `Fr` の定数・encoding を新 field の値と
   して再利用しない。
4. **witness / public schema を固定する（§6）。** public の列数・値数・順序を descriptor /
   profile に固定し、verifier caller が独立に構築した expected public と照合する。
5. **制約を再記述する。**
   - **addition + copy:** private `a, b`、public `c = a + b`、copy constraint で `a` を
     第 2 gate でも再利用する（`0x2_2001` / AIR `(11,1)`、fixture `3,5,8`）。
   - **mul-add + copy:** private `a, b`、public `c = a*b + a`、copy で `a`（Plonky3 では
     `a` と `m=a*b`）を第 2 gate で再利用する（`0x2_2002` / AIR `(12,1)`、fixture
     `3,5,18`）。
   - **u128 2-in/2-out conservation:** private 4 個の u128 `in0, in1, out0, out1`、public
     `[total_in, total_output]`（Plonky3 は 2 個の U128 field = 16 Goldilocks fields）。
     8×16-bit limb 分解と boolean bit 再構成による range check、checked addition の
     boolean carry chain と先頭 / 最終 carry zero（overflow 拒否）、
     `total_in == total_output` を回路内制約として課す（`0x2_2003` / AIR `(13,1)`、
     fixture `7+11=5+13 -> [18,18]`、1 増額 `[18,19]` 拒否、`max+max` overflow 拒否）。
   - **witness decoder の reject だけを range soundness の根拠にしない。** bit の boolean、
     再構成、carry、overflow を constraint-level で確認する。
6. **新しい鍵・params・proof・fixture を生成する。** 旧 proof / VK / PK / params / SRS /
   public inputs を流用しない。
7. **正負テストと独立 public input を追加する。** §10 の negative matrix を実施する。

## 5. field / hash migration

| 旧 | 新（Pasta / Zakura） | 新（Goldilocks / Plonky3） |
|---|---|---|
| BN254 `Fr`（32B canonical BE） | Pasta `Fp`（32B canonical BE、modulus 以上拒否） | Goldilocks（8B canonical LE、`>= p` 拒否） |
| genshi Keccak transcript / KZG SRS | upstream Zakura Vesta IPA / transcript、trusted setup 不要 | Hiding FRI + Poseidon2 / transcript prefix、trusted setup 不要 |
| 旧 `RCPLK1` VK / SRS / proof | 新 `ApprovedCircuit` の independent `vk_digest` / `params_digest` | consumer-owned AIR descriptor の source / layout / dependency digest pin |
| 旧 Fr 定数・digest・点符号化 | 新 field で意味を再定義し、新 key / fixture を生成 | 同左 |

**禁止:** 32-byte バイト列を同じ長さだからとそのまま別 field 要素として読むこと、modulus を
法とする reduction を整数 range / conservation 検査の代わりにすること、旧 hash digest /
commitment を新 profile へ流用すること。u128 は limb/carry で整数として拘束し、overflow は
明示拒否する。Pasta / Goldilocks も従来型の暗号候補であり、PQ / AI-safe を主張しない。

## 6. witness / public schema と trusted config

- **witness schema:** 正確なバイト長、canonical encoding、値の並び、非 canonical / trailing
  bytes / wrong length の拒否を `from_witness` または AIR witness decoder で厳格検証する。
  Add / MulAdd は 2 個の canonical `Fp` big-endian（64 B）または 2 個の canonical
  Goldilocks LE（16 B）。ConservationU128 は LE u128 4 値（64 B）または 4 個の U128
  （64 B）。decoder の拒否だけを制約健全性の根拠にしない。
- **public schema:** Pasta は `ExternalCircuitProfile` の instance columns（Add / MulAdd は
  `[1]`、ConservationU128 は `[2]`）。Plonky3 は AIR descriptor の固定 schema（Add /
  MulAdd は Field `c` 1 値、U128 は `total_in, total_output` の 2 U128 = 16 fields）。
- **expected public inputs:** verifier caller が設定ファイル・台帳など proof 外部から独立に
  構築して渡す。proof 内の public 値のコピーを信頼しない。
- **trusted config / manifest:** scheme、curve/field、PCS、transcript、hash profile、
  circuit id/version、AIR id/revision、public schema、params/key provenance、size limits を
  記録し、build-time pin または caller の trusted config とする。proof に同梱された
  VK/digest/profile を承認根拠にしない。

## 7. Pasta / Zakura IPA 移行例（external ApprovedCircuit）

移行例 crate: [`examples/plonk-bn254-migration`](../../examples/plonk-bn254-migration)
（consumer-owned。標準 bundle / core library の固定 registry の一部ではない）。

| circuit | id | version | 名前 | witness | public instance column | fixture | 制約 |
|---|---:|---:|---|---|---|---|---|
| `AddCircuit` | `0x2_2001` | 1 | `plonk-bn254-add-ipa-migration` | canonical `Fp` `a, b`（64 B BE） | `[1]` = `[c]` | `a=3, b=5, c=8` | `c=a+b`、copy constraint で `a` を第 2 gate でも再利用 |
| `MulAddCircuit` | `0x2_2002` | 1 | `plonk-bn254-muladd-ipa-migration` | canonical `Fp` `a, b`（64 B BE） | `[1]` = `[c]` | `a=3, b=5, c=18` | `c=a*b+a`、copy constraint で `a` を第 2 gate でも再利用 |
| `ConservationU128Circuit` | `0x2_2003` | 1 | `plonk-bn254-u128-conservation-ipa-migration` | LE u128 `in0, in1, out0, out1`（64 B） | `[2]` = `[total_in, total_output]` | `7+11=5+13 -> [18,18]`、invalid `[18,19]`、overflow `max+max` 拒否 | 8×16-bit limb / boolean bit 再構成 range、checked addition の boolean carry chain と先頭 / 最終 carry zero、`total_in==total_output` |

実装契約（実装・検証済み。実測は [evidence](plonk-bn254-migration-evidence.md) §6–§10 と branch rule）:

- `ApprovedCircuit` / `ExternalCircuitProfile` を compile-time 登録し、新 circuit ID は
  既存 registry と衝突せず `>= 0x10000`。runtime の回路ロードや任意 VK bytes 受理は行わない。
- `vk_digest` / `params_digest` は fixture manifest / consumer pin / trusted config で独立に
  固定し、proof の自己申告を承認根拠にしない。
- `from_witness` は非 canonical field、trailing bytes、長さ不一致、unknown profile を拒否。
- lifecycle は `prepare -> prove -> verifyPinned`。verify-only profile は prover roots を
  含まず、`prove` を capability 不在として拒否する。
- 旧 `RCPLK1` VK / proof / public inputs は構造的に拒否し、cast / reduce / reinterpret /
  silent fallback / 旧 proof による新規認可を禁止する。新 proof を旧 legacy verifier が
  拒否することも確認する。Add の `a=3,b=5,c=8` は旧 legacy addition と同じ公開値を
  Pasta `Fp` 上で再記述するものであり、旧 bytes / SRS / VK を再利用しない。

## 8. Goldilocks / Plonky3 Hiding FRI external AIR 移行例

実装対象: `examples/plonky3-external-air/src/plonk_bn254_migration.rs`
（consumer-owned。core library の固定 AIR registry / 標準 bundle へ追加しない）。

| AIR | id | rev | 名前 | public | witness | 制約 | fixture |
|---|---:|---:|---|---|---|---|---|
| addition | 11 | 1 | `PlonkBn254Add` | Field `c` | Field `a, b`（16 B LE Goldilocks） | `c=a+b` + copy-equality による `a` 再利用 gate | `a=3, b=5, c=8` |
| mul-add | 12 | 1 | `PlonkBn254MulAdd` | Field `c` | Field `a, b`（16 B LE） | `m=a*b`、copy した `a` と `m` を第 2 gate `c=m+a` で再利用 | `a=3, b=5, c=18` |
| u128 conservation | 13 | 1 | `PlonkBn254U128` | 2 個の U128 field `total_in, total_output`（16 Goldilocks fields） | 4 個の U128 `in0, in1, out0, out1`（64 B） | 8×16-bit range decomposition / recomposition、checked add の boolean carry chain、total equality | `7+11=5+13 -> [18,18]`、invalid / overflow 拒否 |

- AIR id / revision と descriptor の source / layout / dependency digest を consumer が pin
  し、verify 前に profile / AIR identity / schema 順序 / shape / limits を検査する。proof の
  自己申告 digest を承認根拠にしない。
- expected public values は verifier caller が外部から供給する。proof / key / descriptor を
  Pasta / Zakura 例や legacy `RCPLK1` と共有しない。旧 `RCPLK1` proof / VK bytes は新 AIR
  codec が拒否する。
- Hiding FRI の本番 gate（full-ZK、soundness、第三者 KAT、独立監査）は別途の experimental
  gate であり、本移行例を production-ready と表示しない。
- 2026-12-18 再監査で public-only fixtures（`tests/fixtures/plonk_bn254_migration/fri/`）、
  reviewed descriptor pin（add `ad5dcba0...` / mul_add `7fff79ca...` / u128 `cd3a0658...`）、
  typed Nim API、verify-only Native/WASI 9 cases、Native↔WASI fresh proof exchange
  （両方向 9 cases・3 fresh proofs/AIR/direction）、Bare final link（link-only、
  2,492,749 B）、benchmark v2 6 records を追加・検証した。詳細は evidence §7–§10。

## 9. KZG 維持要否の判断と failure / rollback policy

- リポジトリ内の既存 consumer / example / gate を確認した結果、KZG / SRS / gnark 相互運用を
  必須とする consumer evidence は存在しない。**新 BLS12-381 KZG backend / PoC は実装せず、
  external legacy BLS12-381 KZG は NOT ADOPTED / unsupported** とする（ADR-0131 P2）。
- genshi の BN254 / KZG は BN254 の field / group / pairing / KZG types・transcript・
  serialization に結合しており、curve だけを BLS12-381 に単純 swap できない。BLS12-381 は
  従来型の pairing 候補であり、PQ / AI-safe ではない。
- 将来 KZG / PLONK 相互運用が不可欠と evidence で判断された場合のみ、別 ADR の adoption
  gate として、upstream generic backend / license / MSRV / Rust native・WASM 互換のレビュー、
  新 trusted SRS ceremony、codec / 外部 producer の相互運用仕様、subgroup / identity /
  transcript / serialization 監査、独立監査、Native / WASI 実行と Bare Wasm final link の
  実証を要求する。条件未達なら新 KZG profile を追加しない。旧 SRS / `RCPLK1` は再利用
  しない。
- **rollback policy:** 新 profile（Pasta IPA / Goldilocks FRI）に障害・性能・互換性の問題が
  見つかっても、新規資産・新規 circuit・新規 proof の認可を BN254 legacy へ rollback して
  はならない（MUST NOT）。BN254 は 0.4.x migration window の明示 opt-in における履歴 proof
  検証互換専用である。旧 proof の再帰ラップで安全性は回復しない。

## 10. 検証計画とローカル再現コマンド

以下は開発コンテナ内 Ubuntu x86_64 で実行・検証済みのコマンドである。**実行結果・
ケース数・サイズ・性能・制限は [evidence](plonk-bn254-migration-evidence.md) §7–§10 と
branch rule を正本とし、未実行項目を PASS としない。** 固定 toolchain は
[`ci/toolchain.env`](../../ci/toolchain.env)（Nim 2.2.12 / Rust・Cargo 1.99.1 /
WASI SDK 35 / Wasmer 7.6.0）に従う。

```sh
cd /application
git rev-parse HEAD
git status --short

# P0 legacy opt-in 回帰・標準 build の genshi/KZG/plonk symbol 不在・fixture 不変
bash ci/test_plonk_bn254_legacy.sh
cd /application/rustcrypto-ffi
cargo tree --locked --no-default-features --features full -e features
cargo test --locked --lib plonk --no-default-features --features full,bn254-legacy
cd /application

# Pasta / Zakura IPA 移行例（consumer-owned）
cd /application/examples/plonk-bn254-migration
cargo test --locked --release -- --test-threads=1
cd /application

# Plonky3 Hiding FRI AIR 移行例（consumer-owned）
cd /application/examples/plonky3-external-air
cargo test --locked --release
cargo test --locked --release --features verify-only
cd /application

# 新 profile の Nim consumer / 共通 Native・WASI suite / fresh proof exchange /
# verify-only fixture/closure / Bare final link（IPA + FRI）
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_plonk_bn254_migration.sh

# FRI 単体 interop / verify-only / benchmark
WASI_SDK_PATH=/tmp/opencode/wasi-sdk \
WASMER=/tmp/opencode/wasmer-extract/bin/wasmer \
  bash ci/test_proof_interop.sh --profile plonk-bn254-migration-fri
PLONK_BN254_BENCH_RUNS=20 PLONK_BN254_BENCH_WARMUP=2 \
  bash ci/bench_plonk_bn254_migration.sh
# 0.4.0 Stage D の dependency cleanup で FRI descriptor pin が更新されたため、
# `docs/engineering/plonk-bn254-migration-benchmark-v2.jsonl` の既存 FRI 6 records は
# historical 記録として保持する（現行 pin validator の対象外）。現行検証には
# 下記 benchmark command を再実行して新しい JSONL を出力する。

# 正規 repo tasks
nimble test -y
WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer nimble testWasi
WASI_SDK_PATH=/tmp/opencode/wasi-sdk WASMER=/tmp/opencode/wasmer-extract/bin/wasmer nimble buildWasm
```

必須 negative / security 確認項目（2026-12-18 T09–T14 実行済み・詳細は evidence §5・§7–§10）:

- wrong selector / copy / gate / public input order、非 canonical field、trailing bytes /
  oversize / wrong length、range bit tamper / 非 boolean / recomposition 不一致、overflow /
  conservation 不一致、旧 `RCPLK1` proof + VK の拒否。
- これらを Rust の constraint-level test（`MockProver` / AIR constraint checker 等）で確認し、
  witness decoder のみに依存しない。Nim 公開 API で観測できる正負・lifecycle・verify-only
  capability は Native / WASI 共通の Nim suite で確認する。
- verify-only archive / final link に prover roots が含まれないことを closure audit で確認。
- Bare Wasm は final link / import-export / symbol closure のみで実行 PASS としない。
- 旧 legacy verifier と新 profile の相互拒否、旧 fixture 不変、旧 API / wire 意味不変。
- FRI verify-only fixture の独立 descriptor pin（runtime descriptor と fixture/pin の一致）、
  public-only metadata の hash/bytes 検査、prove API の compile-time 非公開、archive/feature/
  final root closure。Bare は link-only・未実行。
- benchmark v2 は backend 2 × target 2 × statement 3 = 12 records を coverage validator で
  検査し、cold/warm/invalid の runs 下限、全 honest proof 検証、p95>=p50、非有限/負値拒否、
  invalid proof accepted 拒否を確認する。IPA（Rust example 公開 API layer）と FRI（Nim typed
  API layer）の数値は層が異なるため直接同等視しない。

## 11. 実験境界・非主張

- Pasta / Zakura IPA と Goldilocks / Plonky3 Hiding FRI は **experimental / 未監査 /
  production-blocked** である。独立監査、full-ZK、総合 128-bit security、第三者 KAT、
  本番資産移行の承認を主張しない。FRI security は透明 HidingFRI/Poseidon2 の experimental
  パラメータ（classical 128-bit target は設計目標）で、IPA の Pasta/Vesta 古典仮定と別物で
  あり、どちらも PQ/AI-safe ではない。
- 本移行ガイドと example は **Browser / JS / Node / Web Crypto / ICP / mobile runtime /
  macOS 実機 / GitHub Actions の実行を保証しない**。Native / Wasmer/WASI（対応 profile）は
  共通 Nim suite で検証し、`wasm32-unknown-unknown` は Bare final link / import-export /
  symbol closure の build/link validation のみで実行 PASS としない。
- 旧 genshi PLONK/BN254 は 0.4.x の明示 opt-in でのみ履歴検証互換を維持する。新規用途では
  廃止（abolished for new use）であり、Stage D（完全削除）は #115 の別ゲートである。
- 性能値・テスト件数・pinned digest の実測は evidence と branch rule に記録する。未測定の
  値を保証値として提示せず、性能を理由に制約・security parameter を弱めない。
