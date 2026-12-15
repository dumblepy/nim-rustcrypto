# Plonky3 application AIR profile 仕様（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- profile id: `0x5033_0003`
- revision: `1`
- 日付: 2026-12-04
- 位置づけ: **experimental / 未監査 / 本番資産用途で有効化しない**
- 対象コード（この文書が記述する実装）:
  `rustcrypto-ffi/src/plonky3/{descriptor,application,application_ffi,application_hash,application_merkle,application_uint,engine,codec,config,profile}.rs`、
  `examples/plonky3-external-air/src/{lib,deposit,spend,ffi}.rs`、
  `examples/plonky3-external-air/nim/{plonky3_app_raw,plonky3_app_example_provider,plonky3_app_example}.nim`、
  `ci/build_plonky3_example_bundle.sh`（example wrapper）、
  `ci/build_plonky3_application_bundle.sh`、`rustcrypto-ffi/tools/build_archives.py`

この文書は現行 application profile の wire・descriptor・registry・C ABI の規範仕様である。
`0x5033_0003` / revision `1` は、Pad10Sponge ベースの現行実装に付与した**識別子の
cutover** であり、旧 application r1（`0x5033_0002` / 1）の復活ではない。
旧 v1 profile（`0x5033_0001`、`RCP3PRF1`/`RCP3PUB1`、26-byte header、9 AIR）は別物であり、
本 profile の proof/public を旧 envelope として解釈してはならない（MUST NOT）。
決定の経緯は [ADR-0107](../adr/ADR-0107-plonky3-application-profile-r1-cutover.md)、
最終所有権と release gate は
[ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md)、
実装の制約被覆と未検証項目は
[plonky3-application-coverage](plonky3-application-coverage.md)、
実装状況は [ADR-0101](../adr/ADR-0101-plonky3-application.md) を参照する。

> **責務境界（Branch 107 / [ADR-0108](../adr/ADR-0108-plonky3-air-framework-boundary.md)）:**
> 本仕様のうち engine、application、descriptor、bounded codec、profile r1、
> 再利用可能な gadget、generic FFI / Nim 型は **library 所有**である。
> DepositLike / SpendLike などの完成 AIR、固定 registry、fixture、sample 固有の
> Nim marker、`librust_crypto_ffi_plonky3_app.a` を含む example archive は
> **example / consumer 所有**であり、通常の library 配布物ではない。
> 通常の `plonky3` feature は汎用 AIR framework であり、固定 v1
> `0x5033_0001` / 1 は library の feature ではなく、独立した
> `examples/plonky3-legacy-air` package が所有する。
> application profile `0x5033_0003` / 1 は現行のまま変更しない。
> 最終所有権は [ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md) を
> 参照する。
>
> Branch 107 P3 で、library の旧 Nim application 互換 API
> （`plonky3_app_compat.nim`、`ffi/plonky3_app.nim`、`AppPlonky3Stark`、
> `Plonky3AppCompatProvider`、`AppCompatBackend`、`-d:rustcryptoPlonky3App`）は
> 完全削除した。固定 `rustcrypto_plonky3_app_*` の raw 宣言は
> `examples/plonky3-external-air/nim/plonky3_app_raw.nim`、archive link と
> provider hook は `plonky3_app_example_provider.nim`、固定 marker / schema は
> `plonky3_app_example.nim` が所有する。library の install tree は generic な
> `plonky3_app.nim` と `plonky3_app_provider.nim` だけを持つ。

## 0. Feature と責務境界

| 区分 | 内容 | 標準配布 |
|---|---|---|
| `plonky3` | 汎用 AIR framework。engine / application / descriptor / codec / profile r1 / gadget / generic FFI。固定 AIR registry を持たない | 通常の library build |
| `plonky3-verify-only` | 汎用 verifier-only。prove symbol / witness decoder / prover RNG を含めない | 用途別 build |
| `examples/plonky3-legacy-air` | 固定 v1 `0x5033_0001` / 1、9 AIR、legacy wire の独立 compatibility package（`publish = false`） | **含めない**。legacy 専用 bundle |
| `plonky3-web` | 汎用 browser / Worker adapter | 用途別 build |
| example / consumer bundle | `examples/plonky3-external-air` の完成 AIR registry と C ABI を含む `librust_crypto_ffi_plonky3_app.a`、fresh consumer の `librust_crypto_ffi_plonky3_fresh_consumer.a` | **含めない**。example / consumer が明示的に生成 |

- `rustcrypto-ffi` に `plonky3-legacy` feature は存在しない。固定 v1 の C ABI /
  registry / fixture は library package に含まれない。
- 新しい AIR の追加・変更は、library のソース変更、固定 ID 追加、Nim の case
  分岐追加、example bundle の再配布を要求しない。consumer は自分の AIR ID /
  revision / schema / registry / C ABI を所有する。
- 独立 consumer（別 AIR ID / revision / schema）の native / WASM / Nim
  verify-only 検証は ADR-0108 Phase B で実装し、F4 で公開 Git 依存と real WASM の
  release gate を追加した。結果は [ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md)
  の Verification status に記録する。

---

## 1. Profile パラメータ

| 項目 | 値 | 実装 |
|---|---|---|
| base field | Goldilocks `p = 2^64 − 2^32 + 1` | `config.rs:25` |
| challenge field | 5 次 binomial extension（320-bit、2-adicity 33） | `profile.rs:30`–`31` |
| hash | Poseidon2 width 12、rate 8、capacity 4 | `profile.rs:34`–`36` |
| digest | 4 Goldilocks elements（32 bytes） | `profile.rs:38`–`39` |
| PCS | `HidingFriPcs` + hiding Merkle MMCS（trace/FRI 双方） | `config.rs:29`–`43` |
| FRI | `log_blowup = 5`、`num_queries = 48`、`max_log_arity = 1`、`log_final_poly_len = 0` | `profile.rs:57`–`60` |
| grinding | batch 16 bits、query 16 bits、OOD 16 bits、commit 0 bits | `profile.rs:61`–`64` |
| hiding | random codewords 5、Merkle salt 4 elements、cap height 0 | `profile.rs:66`–`70` |
| trace | 128 rows 固定（committed degree bits = 8）、上限 16,384 rows | `profile.rs:75`–`80` |
| proof cap | 1 MiB（完全な envelope、header を含む） | `profile.rs:84` |
| witness cap | 64 KiB | `profile.rs:86` |
| public field cap | 128 fields | `descriptor.rs:18` |
| envelope header | 62 bytes | `descriptor.rs:17` |
| descriptor manifest magic | `RCP3AIR2` | `descriptor.rs:19` |
| transcript prefix | `RCP3AIR2`（u64 LE）+ digest 16 × u16 LE | `config.rs:143`–`148` |
| proof / public magic | `RCP3PRF2` / `RCP3PUB2`、version 2 | `application.rs:33`–`34`、`209`–`211` |

- FRI の fold 数は `degree_bits + log_blowup − (log_blowup + log_final_poly_len)`、
  登録 AIR では 8 round になる（`codec.rs` の bounded reader）。
- `engine::register` は hash collision cap として整数 `127` を
  `StarkSecurityParams` に渡し、`ProvenSecurity` の `security_bits() >= 127` を
  要求する（`engine.rs`）。これは「commitment collision cap
  ちょうど」を強制する実験的な floor であり、余裕・union bound を含まない
  （`profile.rs`）。

### 1.1 Profile identity（現行 / retired）

| 区分 | profile id | revision | 状態 |
|---|---|---:|---|
| 固定 legacy `Plonky3Stark` | `0x5033_0001` | 1 | 独立 `examples/plonky3-legacy-air` package のみが提供。9 AIR と wire は不変。library の通常 `plonky3` には含めない |
| 旧 application r1 | `0x5033_0002` | 1 | **retired**。fail-closed で拒否 |
| 旧 application r2 | `0x5033_0002` | 2 | **retired**。fail-closed で拒否 |
| 旧実験版 application r3 | `0x5033_0003` | 3 | **retired**。fail-closed で拒否 |
| 現行 application r1 | `0x5033_0003` | 1 | 唯一の現行 application profile |

- profile id は namespace であり、revision ではない。新 r1 は旧 r1 の復活ではなく、
  現行の Pad10Sponge ベース実装に対する識別子の cutover である。
- retired identity の proof/public は body decode 前に拒否する。互換 fallback、
  migration、multi-profile registry、descriptor-scoped `ApplicationProfile` を
  新設しない（MUST NOT）。
- 固定 legacy `0x5033_0001` / revision 1 は application profile の廃止対象では
  ない。本 cutover で変更しない。ただし Branch 107 の framework boundary に
  より、library の `plonky3` からは外し、独立した
  `examples/plonky3-legacy-air` package が所有する。
- example AIR の revision 1 / 2 は profile revision と独立であり、両方を維持する
  （§5.4）。これらは example / consumer 所有の固定 AIR であり、library の標準
  registry ではない。
- 通常の `plonky3` は固定 AIR を登録しない。未知の `(air, revision)` を受理
  するのではなく、consumer の trusted registry が所有する AIR だけを解決する。

### 1.2 Sponge（Pad10Sponge、現行 profile identity）

- ネイティブ hash は上流 `p3_symmetric::Pad10Sponge` の `hash_iter` を使う。
  独自の加算吸収・終端マーカーは存在しない。
- domain 分離は IV 容量タグではなく、domain ごとの `Increment` derangement
  `d(x) = x + (domain + 1)` で行う。Merkle compressor は u32 domain の
  `d+1` と衝突しない `p − 1` を使う。
- 吸収は overwrite。位置 `position < len` はメッセージ、`position == len`
  は sentinel `d(0) = increment`、それ以降は 0。最終ブロックが満杯
  （`len` が非ゼロの rate 倍数）の場合は `state[RATE] += increment` の
  容量パディングを行う。
- ブロック数は空メッセージ 1、それ以外 `ceil(len / 8)`。外部 AIR の
  メッセージ長 `7, 9, 13, 25` と Merkle `8` は幅不変である。
- AIR は吸収、sentinel、容量パディング、全ラウンド、ブロック連結、
  最終 digest を同じ statement として拘束する。
- Pad10Sponge は現行 profile `0x5033_0003` / revision 1 の下で維持する。
  profile revision 番号は sponge 実装の版番号ではない。旧 application identity
  （`0x5033_0002` / 1、`0x5033_0002` / 2、`0x5033_0003` / 3）の
  digest / proof / public / fixture は受理しない。新 `0x5033_0003` / 1 は
  旧 r1 の digest を復活させるものではない。

## 2. Descriptor と AIR identity

### 2.1 `AirDescriptor`

`AirDescriptor` は trusted Rust 定数であり、manifest・proof・witness から構築しては
ならない（MUST NOT）。フィールドは次の群（`descriptor.rs:144`–`156`）。

| フィールド | 意味 |
|---|---|
| `air_id`, `air_revision` | AIR identity。0 は不可 |
| `source_digest` | external crate の `src/` 配下全 `.rs` の SHA-256（後述の限界あり） |
| `layout_digest` | 列配置・制約レビューの識別子 |
| `dependency_digest` | 共有 AIR/gadget source と Cargo manifest/lock の合成 SHA-256（`Cargo.lock` 単独ではない） |
| `context_digest` | アプリケーション文脈の識別子 |
| `public_schema` | 公開入力の exact schema |
| `witness_schema` | 秘密 witness の exact schema |
| `shape` | rows/width/degree/public/quotient/next-row |
| `limits` | witness/public/proof/decode allocation の上限 |

`validate()`（`descriptor.rs:184`–`236`）が要求する条件:

- `air_id != 0`、`air_revision != 0`、4 digest がすべて非ゼロ。
- `trace_rows` は `128..=16384` かつ 2 の冪、`committed_degree_bits == log2(rows) + 1`。
- `trace_width != 0`、`max_constraint_degree != 0`、`constraint_count_bound != 0`、
  `quotient_chunks` は 2 の冪。
- `next_row_columns` は昇順・重複なし・`< trace_width`。
- schema の field 名は 1..=63 bytes、先頭が小文字、`[a-z0-9_]` のみ、重複なし。
- public schema の合計 field 数が `public_count` と一致し、128 以下。
- witness schema の合計 compact bytes が `limits.witness_bytes` と一致し、64 KiB 以下。
- `limits.public_bytes == 62 + public_count * 8`。
- `limits.max_proof_bytes` は `63..=1 MiB`、`max_decode_alloc_bytes != 0`。

`resolve_descriptor()`（`descriptor.rs:371`–`391`）は全 descriptor を validate し、
同一 `(air_id, air_revision)` の重複を `DuplicateIdentity` として拒否する。

### 2.2 Canonical manifest（`RCP3AIR2`）

digest は JSON ではなく、次の固定順バイナリの SHA-256 である
（`descriptor.rs:238`–`299`）。整数はすべて little-endian、alignment/padding なし。

| offset | bytes | 内容 |
|---:|---:|---|
| 0 | 8 | magic `RCP3AIR2` |
| 8 | 4 | profile id `0x50330003` |
| 12 | 4 | profile revision `1` |
| 16 | 4 | air id |
| 20 | 4 | air revision |
| 24 | 32 | `source_digest` |
| 56 | 32 | `layout_digest` |
| 88 | 32 | `dependency_digest` |
| 120 | 32 | `context_digest` |
| 152 | 4 | `trace_rows` |
| 156 | 4 | `committed_degree_bits` |
| 160 | 4 | `trace_width` |
| 164 | 4 | `public_count` |
| 168 | 4 | `max_constraint_degree` |
| 172 | 4 | `constraint_count_bound` |
| 176 | 4 | `quotient_chunks` |
| 180 | 4 | preprocessing column count（常に 0、reserved） |
| 184 | 4 | periodic column count（常に 0、reserved） |
| 188 | 4 | `next_row_columns` の個数 `n` |
| 192 | 4n | next-row column index（昇順） |
| 192+4n | 4 | `witness_bytes` |
| 196+4n | 4 | `public_bytes`（header 込み exact 長） |
| 200+4n | 4 | `max_proof_bytes`（header 込み上限） |
| 204+4n | 8 | `max_decode_alloc_bytes` |
| 212+4n | 4 | public schema の field 数 |
| … | 可変 | public schema entry × 件数 |
| … | 4 | witness schema の field 数 |
| … | 可変 | witness schema entry × 件数 |

- schema entry は `encoding: u8`、`name_len: u8`、`name: ASCII`（`descriptor.rs:286`–`293`）。
  区切り・終端・件数以外の長さ情報はない。
- reserved の preprocessing/periodic は manifest に常に 0 を書く。ただしこれは
  「記述子が 0 と主張する」だけであり、実際の AIR が preprocessing/periodic を
  持たないことは `application::registration` が別途検査する
  （`application.rs:78`–`83`）。
- `source_digest` は external crate の `build.rs` が `src/` 配下の**全 `.rs`**
  （`lib.rs`、`deposit.rs`、`spend.rs`、`ffi.rs` 等）をパス順・長さ前置で hash
  した値である。`src/lib.rs` だけを hash するのではない。
- `dependency_digest` は `Cargo.lock` の SHA-256 そのものではない。
  `rustcrypto-ffi/Cargo.toml`、`rustcrypto-ffi/Cargo.lock`、および共有 AIR /
  gadget / profile / codec / descriptor の source（`air.rs`、`hash.rs`、
  `profile.rs`、`descriptor.rs`、`application*.rs`、`codec.rs`、`registry.rs`
  等）をラベル付き・長さ前置で hash した合成値である。lockfile-only の digest
  では検出できない path 依存の AIR/gadget 変更を検出する。
- artifact の同一性は commit/Cargo.lock と reviewer の pin に依存する
  （§10 の残課題）。

### 2.3 Transcript binding

verifier は descriptor digest を次の形で challenger に observe する
（`config.rs:143`–`148`）。

1. `Val::from_u64(u64::from_le_bytes(b"RCP3AIR2"))`
2. digest 32 bytes を 2 bytes ずつ区切り、16 個の `u16` LE として observe

さらに envelope header の profile/air/revision/digest を descriptor と比較する
（`application.rs:239`–`251`）。header を別 AIR に relabel して digest も差し替えた
proof は、構造検査は通るが transcript が一致しないため verify に失敗する
（`examples/plonky3-external-air/src/lib.rs` の
`external_statement_is_bound_to_its_identity_and_expected_values`）。

### 2.4 Descriptor と実 AIR の照合

`registration()`（`application.rs:64`–`181`）は verify/prove の前に毎回、実 AIR と
descriptor を独立に照合する。不一致は `InvalidParameter`。

- rows / committed degree / `layout.main_width == trace_width`。
- `layout.num_public_values == public_count`。
- preprocessing width 0、`preprocessed_trace()` なし、periodic column 0。
- `assumes_boolean_trace()` なし、`public_boundary_io()` なし。
- `main_next_row_columns()` が descriptor の `next_row_columns` と完全一致。
- `rows >= 2 * (48 + 5 * (1 + next_row の有無))`。
- symbolic constraint 数 `> 0` かつ `<= constraint_count_bound`、
  symbolic 最大 degree が descriptor と完全一致、`chunk_degree <= 2^log_blowup`。
- `quotient_chunks == max(chunk_degree, 1).next_power_of_two() * 2`。
- すべての public column が制約から参照され、next-row として読む列はすべて
  `next_row_columns` に宣言されている。
- `ProvenSecurity` の `security_bits() >= 127`。

この参照検査は「参照漏れ」の検出であり、制約の代数的な意味・selector schedule・
キャンセルを証明しない（`application.rs:114`–`115` のコメント）。未知 ID・重複 ID・
cross-AIR/profile/revision は decode 前に拒否する。

## 3. Transport encoding

### 3.1 Witness（compact）と AIR/public 表現

| encoding tag | 型 | witness bytes | AIR field 数 | public body bytes | AIR 内表現 |
|---:|---|---:|---:|---:|---|
| 1 | Field | 8 | 1 | 8 | canonical Goldilocks 1 要素（`< p`） |
| 2 | Bool | 1 | 1 | 8 | 0/1 の 1 要素 + boolean 制約 |
| 3 | u64 | 8 | 4 | 32 | 4 × 16-bit LE limb（全域） |
| 4 | u80 | 10 | 5 | 40 | 5 × 16-bit LE limb（全域） |
| 5 | u128 | 16 | 8 | 64 | 8 × 16-bit LE limb（全域） |
| 6 | Address20 | 20 | 10 | 80 | 10 × 16-bit limb（byte 順保存） |
| 7 | Bytes32 | 32 | 16 | 128 | 16 × 16-bit limb（任意 byte） |
| 8 | Digest4 | 32 | 4 | 32 | 4 × canonical Goldilocks 要素 |

- limb は `b[2i] + 256*b[2i+1]`。**最初の byte が最初の limb の low byte** である。
  byte 列を整数へ読み替えたり、endian を暗黙に反転したりしない。
- 整数は 16-bit limb に分割するだけで、Goldilocks 要素へ reduction しない。
  したがって `p..2^64−1` や `2^64..2^128−1` も表現できる（`application_uint.rs:1`–`6`）。
- `Bytes32` / `Address20` は任意 byte を保持し、**field へ reduction しない**。
- `Digest4` は 4 要素すべてが canonical（各 `< p`）でなければならない。
- witness の型別検査（`descriptor.rs:344`–`368`）: `Field`/`Digest4` は各 8 bytes が
  canonical、`Bool` は 0/1、整数/byte 型は任意の byte を受ける。
- public body の型別検査（`descriptor.rs:332`–`342`）: `Bool` は 0/1、
  整数/byte 型は各 limb が `<= 65535`。`Field`/`Digest4` は全体の canonical 検査済み。

### 3.2 Public body

- `decode_public_body` / `encode_public_body`（`descriptor.rs:311`–`330`）は
  `public_count * 8` bytes 以外を `PublicLength` で拒否する。
- 余分な field、不足 field、trailing byte は受理しない（exact count）。
- すべての public field は AIR の `public_values` に直接対応し、proof 内の自己申告を
  使わない。

### 3.3 Witness 長

- witness は descriptor の `witness_bytes` と完全一致しなければならない
  （`descriptor.rs:345`–`349`）。schema ごとの compact bytes の和と一致する。
- prover は decode 前にこの検査を行い、`Zeroizing` の下で decode する
  （`application.rs:339`–`350`）。

## 4. Envelope（`RCP3PRF2` / `RCP3PUB2`）

header は proof/public で同一の 62 bytes（`application.rs:201`–`256`）。version は 2。

| offset | bytes | 内容 |
|---:|---:|---|
| 0 | 8 | magic（`RCP3PRF2` または `RCP3PUB2`） |
| 8 | 2 | envelope version = 2（LE） |
| 10 | 4 | profile id `0x50330003`（LE） |
| 14 | 4 | profile revision `1`（LE） |
| 18 | 4 | AIR id（LE） |
| 22 | 4 | AIR revision（LE） |
| 26 | 32 | descriptor SHA-256 |
| 58 | 4 | payload length（LE） |
| 62 | n | payload |

- proof envelope の総長は `limits.max_proof_bytes` 以下、public envelope の総長は
  `limits.public_bytes`（= `62 + public_count*8`）と完全一致。
- magic/version/profile/revision/air/digest/length のいずれかが違えば拒否する。
- public payload は §3.2 の exact body。
- proof payload は pinned p3 0.8 proof を bincode v1 の default（fixint LE）で
  encode したもの（`codec.rs` の encode 専用 bincode）。decode は bincode ではなく、
  descriptor から導出した exact shape を読む専用 reader（`codec.rs` の checked reader）。
  - commitments: trace cap 1、quotient cap 1、random cap は必須（hiding）。
  - opened values: trace local `width`、trace next は `trace_next` に一致、
    preprocessed は 2 つの absent flag、quotient は `quotient_chunks`（16）chunk ×
    5 challenge、random 5 challenge。
  - hiding batch は 3 個（random 1×1、trace 1×(1 or 2) point、quotient 16×1）。
  - FRI は 8 fold、各 fold 48 sibling、multiproof、final poly 1、query/batch/OOD PoW。
  - `commit_pow_witnesses` は commit PoW 0 bits のためすべて 0 でなければならない。
  - `degree_bits` は descriptor と一致、trailing byte は拒否、割当は
    `max_decode_alloc_bytes` の累計 budget 内（`codec.rs` の allocation budget）。
- `validate_proof` はこの構造検査のみで、暗号検証ではない（§7）。

## 5. AIR registry（example / consumer 所有）

`rustcrypto_plonky3_app_*` を export する external crate が固定 table を持ち、
ライブラリは AIR 型を知らない（`examples/plonky3-external-air/src/ffi.rs:1`–`9`）。
未知 `(air, revision)` は decode 前に `INVALID_PARAMETER` を返す。

本節の registry は **example / consumer 所有**である。通常の `plonky3` build は
この table を含まず、`librust_crypto_ffi_plonky3_app.a` も生成しない。consumer は
自分の AIR 型、`(air, revision)`、schema、C ABI symbol を持つ独立 crate を作る。
library に固定 ID を追加したり、Nim に case 分岐を追加したりする必要はない。

### 5.1 共通 shape（example registry）

| 項目 | DepositLike (3/1) | Spend (4/1) |
|---|---:|---:|
| `trace_rows` | 128 | 128 |
| `committed_degree_bits` | 8 | 8 |
| `trace_width` | 1,518 | 1,684 |
| `public_count` | 17 | 27 |
| `max_constraint_degree` | 8 | 8 |
| `constraint_count_bound` | 8,192 | 8,192 |
| `quotient_chunks` | 16 | 16 |
| `next_row_columns` | 0..=25（26 列） | 0..=1683（全 1,684 列） |
| `witness_bytes` | 48 | 2,210 |
| `public_bytes` | 198 | 278 |
| `max_proof_bytes` | 1,048,576 | 1,048,576 |
| `max_decode_alloc_bytes` | 2,097,152 | 2,097,152 |

### 5.2 DepositLike（air 3 / revision 1）

定義 `examples/plonky3-external-air/src/deposit.rs`。synthetic な deposit 風 statement で、
wallet の実 deposit ではない。

public schema（宣言順、`public_count = 17`）:

| # | field | encoding | fields |
|---:|---|---|---:|
| 0 | `context` | Field | 1 |
| 1–8 | `amount` | U128 | 8 |
| 9–12 | `commitment` | Digest4 | 4 |
| 13–16 | `receipt` | Digest4 | 4 |

witness schema（宣言順、3 fields、48 bytes）:

| field | encoding | bytes |
|---|---|---:|
| `key` | U128 | 16 |
| `nonce` | U128 | 16 |
| `amount` | U128 | 16 |

意味と制約:

- `commitment = Sponge(domain 0x1001, context || key || nonce || amount limbs)`。
  message 長 25 fields（`deposit.rs:47`、`259`–`266`）。
- `receipt = Sponge(domain 0x1002, context || amount limbs || commitment)`。
  message 長 13 fields（`deposit.rs:48`、`324`–`326`）。
- 3 つの active row: row 0 が range/private/public 束縛、row 1 が commitment、
  row 127 が receipt。それ以外は padding で、`first`/`commit`/`last` selector に
  よって全列 0 を強制する（`deposit.rs:153`–`243`）。
- private 24 limb は 16-bit range、3 群それぞれの limb 和は inverse により非ゼロ。
  amount は u128 全域（fixture は `0xff..ff`）を表現する。
- 全 private limb は row 0→row 1 で copy され、commitment の入力と一致する。
- padding row の未使用列は 0、row 0 の余剰 payload も 0。

### 5.3 Spend（air 4 / revision 1）

定義 `examples/plonky3-external-air/src/spend.rs`。2-in/2-out の synthetic spend で、
公開 policy（nullifier 一意性・期限・台帳）は含まない。

public schema（宣言順、`public_count = 27`）:

| # | field | encoding | fields |
|---:|---|---|---:|
| 0 | `context` | Field | 1 |
| 1–4 | `root` | Digest4 | 4 |
| 5–8 | `tag_0` | Digest4 | 4 |
| 9–12 | `tag_1` | Digest4 | 4 |
| 13–16 | `output_0` | Digest4 | 4 |
| 17–20 | `output_1` | Digest4 | 4 |
| 21–24 | `fee` | U64 | 4 |
| 25 | `recipient` | Field | 1 |
| 26 | `expiry` | Field | 1 |

witness schema（宣言順、80 fields、2,210 bytes）:

| field | encoding | bytes |
|---|---|---:|
| `input_0_key`, `input_0_rho` | Field | 8 each |
| `input_0_amount` | U64 | 8 |
| `input_1_key`, `input_1_rho` | Field | 8 each |
| `input_1_amount` | U64 | 8 |
| `output_0_owner`, `output_0_rho` | Field | 8 each |
| `output_0_amount` | U64 | 8 |
| `output_1_owner`, `output_1_rho` | Field | 8 each |
| `output_1_amount` | U64 | 8 |
| `dummy_0`, `dummy_1` | Bool | 1 each |
| `path0_00` … `path0_31` | Digest4 × 32 | 1,024 |
| `path0_directions` | Bytes32 | 32 |
| `path1_00` … `path1_31` | Digest4 × 32 | 1,024 |
| `path1_directions` | Bytes32 | 32 |

`path0_NN` / `path1_NN` は `NN = 00..31` の 32 個で、各 32 bytes。
`path0_directions` / `path1_directions` は 32 bytes で、byte i が level i の
direction（0/1）。32 level 分をすべて使い、未使用 byte はない。

意味と制約:

- note commitment は `Sponge(domain 0x1010, context || key || rho || amount[4])`
  （7 fields、`spend.rs:32`、`224`–`233`）。
- spend tag は `Sponge(domain 0x1011,
  context || key || rho || recipient || expiry || 0 || 0)`（7 fields、`235`–`246`）。
- 6 つの hash row（note 4 + tag 2）を selector で schedule し、各 row の hash
  columns は 372。row 間で private 値と selector を copy する（`spend.rs:248`–`369`）。
- 2 本の Merkle path は単一路径 core (`application_merkle::MerklePathLayout`)
  を example policy (`merkle_pair.rs`) が 2 本合成し、独立した
  sibling/direction/leaf 列を持ち、level 31 で同じ `root` に合流する
  （fixture は `spend.rs:510`–`530`）。
- 金額: `input0 + input1 = input_sum`、`output0 + output1 = output_sum`、
  `output_sum + fee = input_sum` を checked 16-bit limb 加算で拘束する。
  各 operand は 4 limb + 64 range bits（`spend.rs:314`–`330`）。
- `tag_0 != tag_1` を 4 limb の全 zero 検出（prefix AND）で強制する
  （`spend.rs:331`–`341`）。
- dummy path は leaf/sibling/direction の 0 条件と、note words の 0 条件を持つ
  （`spend.rs:290`–`302`、`merkle_pair.rs` の dummy policy）。
- root/tags/outputs/fee/recipient/expiry はすべて public に束縛される。

### 5.4 AIR revision 2 compact AIR（experimental optimization）

AIR revision 1 を維持したまま、layout のみを変えた AIR revision 2 を追加する。
public / witness schema、hash semantics、domain、public count は AIR revision 1
と同一で、descriptor digest と envelope の `air_revision` だけが異なる。
AIR revision は profile revision と独立であり、両方とも現行 profile
`0x5033_0003` / revision 1 の下で有効である。AIR v1 と v2 の proof/public
envelope は相互運用しない（revision で拒否）。

| AIR | revision | trace rows | trace width | max degree | quotient | proof 目安 |
|---|---:|---:|---:|---:|---:|---:|
| DepositLike | 1 | 128 | 1,518 | 8 | 16 | ~922 KiB |
| DepositLike | 2 | 128 | **488** | 8 | 16 | ~443 KiB |
| Spend | 1 | 128 | 1,684 | 8 | 16 | ~998 KiB |
| Spend | 2 | 128 | **570** | 8 | 16 | ~482 KiB |

- DepositV2: sponge を 1 block/行（commit 4 行、receipt 2 行）で state chain し、
  range bits を 6 行（64 bit/行）に配置。`SpongeBlock` API を使用する。
- SpendV2: Merkle を 1 ハッシュ/行（2 lane × 32 level = 64 行）にし、note/tag/
  Merkle で単一の sponge block 列（372）を共有。range bits を 7 行に配置。
- C ABI / registry は `(air_id, revision)` で両方を解決する。canister は
  revision 1/2 を受理する。example の Nim adapter は
  `plonky3_app_example_provider.nim`（provider / `plonky3_app` archive link）、
  `plonky3_app_raw.nim`（raw `importc` 宣言）、`plonky3_app_example.nim`
  （固定 marker / schema）に分かれており、`Plonky3DepositLikeV2` /
  `Plonky3SpendLikeV2` を提供する（revision 1 の API は不変）。これらは
  library の標準 export ではなく、example bundle を使う consumer が
  `--path:examples/plonky3-external-air/nim` で明示 import する。

## 6. C ABI

external crate が次の symbol を export する（`examples/plonky3-external-air/src/ffi.rs`）。
library 側 helper は `rustcrypto-ffi/src/plonky3/application_ffi.rs`。
Nim 側では固定 symbol の宣言と link を library が所有しない。raw 宣言は
`examples/plonky3-external-air/nim/plonky3_app_raw.nim`、archive link と
provider hook は `plonky3_app_example_provider.nim` が所有する。library の
install tree に `rustcrypto_plonky3_app_*` の `importc` や
`linkRustCryptoArchive("plonky3_app")` は存在しない。

| symbol | 戻り | 引数 |
|---|---|---|
| `rustcrypto_plonky3_app_inspect` | `int32` | `air, revision, out, cap, written` |
| `rustcrypto_plonky3_app_verify` | `int32` | `air, revision, proof, proof_len, expected, expected_len` |
| `rustcrypto_plonky3_app_prove` | `int32` | `air, revision, witness, witness_len, expected, expected_len, out, cap, written`（prover build のみ） |
| `rustcrypto_plonky3_app_proof_validate` | `int32` | `air, revision, proof, proof_len` |
| `rustcrypto_plonky3_app_public_values_validate` | `int32` | `air, revision, expected, expected_len` |
| `rustcrypto_plonky3_app_sponge` | `int32` | `domain, message, message_len, out, cap, written` |
| `rustcrypto_plonky3_app_merkle` | `int32` | `left, left_len, right, right_len, out, cap, written` |
| `rustcrypto_plonky3_app_max_proof_len` | `usize` | なし（登録 AIR の descriptor `max_proof_bytes` の最大値） |

### 6.1 third-party AIR の dispatch

external crate は `rust_crypto_ffi::application_air_dispatch!` で固定 registry を
1 回宣言し、`inspect` / `verify` / `proof_validate` /
`public_values_validate` / `prove` の本体を生成できる。未知の
`(air, revision)` は `INVALID_PARAMETER` になる。

```rust
#[unsafe(no_mangle)]
pub unsafe extern "C" fn app_verify(
    air: u32, revision: u32,
    proof: *const u8, proof_len: usize,
    expected: *const u8, expected_len: usize,
) -> c_int {
    rust_crypto_ffi::application_air_dispatch!(
        air, revision,
        { (3, 1) => DepositLike, (4, 1) => Spend },
        verify(proof, proof_len, expected, expected_len)
    )
}
```

`prove` の arm は `plonky3-verify-only` では `prove_entry` が存在しないため
コンパイルできない。app 側で `#[cfg(not(feature = "verify-only"))]` を付ける。

### 6.1 Buffer / ownership 契約

- caller が全 buffer の所有者。Rust 側は借用して書き込むだけで、Rust 所有の
  メモリを返さない（`application_ffi.rs:1`–`12`）。
- 入力長はまず上限と比較する。`len > limit` は `INVALID_LENGTH`。この検査は
  null 判定より先なので、上限超過の null 入力も `INVALID_LENGTH` になる。
- `len == 0` は null pointer でも空入力として受理する。`len > 0` の null は
  `NULL_INPUT_WITH_DATA`。
- pointer + len の address arithmetic overflow は `INVALID_PARAMETER`。
- 入力と出力の範囲が重なる場合、および出力と `written` が重なる場合は
  `INVALID_PARAMETER`（`application_ffi.rs:37`–`48`、`100`–`107`）。
  `verify` / `proof_validate` / `public_values_validate` は出力を持たないため
  overlap 検査は行わない。pointer が実メモリとして有効であることは caller の契約。
- `written` は最初に null 検査し、成功・失敗にかかわらず 0 を書く。成功時のみ
  実長を設定する。短い出力は `OUTPUT_TOO_SHORT` で、出力内容は変更しない
  （temporary buffer を作って容量確認後に `copy_nonoverlapping`）。
- `inspect` は descriptor manifest を返すだけで prover を実行しない。出力が null なら
  `NULL_OUTPUT`、非 null で容量不足なら `OUTPUT_TOO_SHORT`（`written = 0` のまま）。
  C ABI の `inspect` は `application::inspect` を呼び、登録時の shape/security
  照合を実行してから manifest を返す（prover は起動しない）。
- 全 entry point は `catch_unwind` で `PANIC` に変換する。`panic=abort` の
  target では最後の砦にならないため、入力検査を先に行う。
- `prove` は OS CSPRNG を使い、entropy 取得失敗は `RANDOM_FAILED`。witness は
  `Zeroizing` で decode し、trace が制約検査に失敗した場合は trace を 0 で埋めて
  から `InvalidWitness` を返す（`application.rs:347`–`361`）。上流 prover 内部の
  全コピーの zeroize は保証しない。
- `sponge` の message は 8 bytes の倍数、最大 8,192 fields（65,536 bytes）。
  部分要素（8 の倍数でない）と長すぎる入力は `INVALID_LENGTH`、非 canonical
  field は `INVALID_FIELD_ELEMENT` を返す（WASM の `InvalidFieldElement` と一致）。
- `merkle` は left/right 各 32 bytes の canonical Digest4。非 canonical は
  `INVALID_FIELD_ELEMENT`。
- 固定 v1 legacy の C ABI は `examples/plonky3-legacy-air/src/ffi.rs` が所有する。
  同じ status code を使うが、入力と出力の overlap 検査および `written` との
  overlap 検査は application helper 側だけにある。legacy symbol と application
  symbol を混同しない。library package に legacy `ffi.rs` は存在しない。

### 6.2 Status code

| code | 名前 | 用途 |
|---:|---|---|
| 0 | `OK` | 成功 |
| 1 | `NULL_OUTPUT` | 出力/written が null |
| 2 | `OUTPUT_TOO_SHORT` | 出力容量不足 |
| 3 | `NULL_INPUT_WITH_DATA` | 長さ > 0 で入力が null |
| 8 | `VERIFICATION_FAILED` | 暗号検証失敗 |
| 9 | `INVALID_LENGTH` | 長さ上限超過、envelope 長不一致、sponge 長 |
| 15 | `INVALID_PARAMETER` | 未知 AIR/revision、descriptor/AIR 不一致、overlap |
| 19 | `RANDOM_FAILED` | entropy 取得失敗 |
| 20 | `INVALID_FIELD_ELEMENT` | 非 canonical field/digest |
| 22 | `INVALID_PROOF_FORMAT` | proof encoding、witness 形式 |
| 24 | `INVALID_PUBLIC_INPUT_COUNT` | public の長さ/形式 |
| −1 | `PANIC` | catch_unwind による panic 捕捉 |

`P3Error` の対応は `error.rs` に分離されている。`InvalidWitness` と
`ProofEncoding` はどちらも 22 に写像される。固定 v1 の `registry.rs` と
legacy envelope は独立 `examples/plonky3-legacy-air` package にのみ存在し、
library ではコンパイルされない。

### 6.3 Verify-only build

`--features verify-only`（= `rustcrypto-ffi/plonky3-verify-only`）では
`rustcrypto_plonky3_app_prove` を export せず、prover 用 trait / codec encoder /
entropy 取得コードを compile しない。CI は `nm` で
`rustcrypto_plonky3_app_prove` と legacy `rustcrypto_plonky3_prove` の不在を監査する
（`ci/build_plonky3_application_bundle.sh:74`–`82`）。

## 7. Archive / release layout（example / consumer bundle）

> 本節の archive は **example / consumer bundle** であり、通常の library
> release artifact ではない。固定 v1 archive は
> `examples/plonky3-legacy-air` の明示時だけ、application archive は
> example / consumer の明示時だけ生成する。標準
> `rustcrypto-ffi/tools/archives.json` に `plonky3` legacy entry は置かない。

- 生成（推奨 wrapper）:
  `ci/build_plonky3_example_bundle.sh <target> [prover|verify-only]`
  - 既存の `ci/build_plonky3_application_bundle.sh <target> [prover|verify-only]`
    をそのまま呼ぶ。既存 CI の引数・成果物・symbol audit は変更しない。
  - target: `linux-x86_64`、`wasm32-unknown-unknown`、`wasm32-wasip1`
  - prover profile dir: `rustcrypto-ffi/dist/<target>/plonky3-app`
  - verify-only profile dir: `rustcrypto-ffi/dist/<target>/plonky3-app-verify-only`
- external crate の staticlib `libplonky3_external_air.a` を staging とし、
  `rustcrypto-ffi/tools/build_archives.py --extra-config
  examples/plonky3-external-air/tools/archives-app.json` で object provenance ごとに
  分割する。extra config の archive id は `plonky3_app`、root は `src/ffi.rs`。
- 成果物は `librust_crypto_ffi_plonky3_app.a` と `common`、`sha256` などの
  方式別 archive。集約 `.a` は作らない・配布しない。Nim の link closure は
  `plonky3_app` + `sha256` + `common` を同一 bundle から解決することを
  `examples/plonky3-nim-ic-verifier/link.py:24`–`30` が検査する。
- Nim の `linkRustCryptoArchive("plonky3_app")` は
  `examples/plonky3-external-air/nim/plonky3_app_example_provider.nim` の一箇所
  だけに置く。raw module は宣言専用であり、旧 `-d:rustcryptoPlonky3App` の
  auto-link は存在しない。provider を明示 import したのに archive が無い場合は
  resolver が fail closed し、他 archive へ fallback しない。
- bundle は `validate_rustcrypto_ffi_bundle.sh`、symbol audit、`sha256sum` を通す。
  必須 symbol は inspect/verify/sponge/merkle（+ prover build では prove）。
- CI:
  - `ci/test_plonky3_application.sh`: native 両 feature、fixture 生成、
    prover/verify-only bundle、manifest の prove symbol 有無、任意で Worker/PocketIC。
  - `ci/test_plonky3_application_web.sh`: wasm-bindgen 0.2.129 + 実 Chromium。
  - `ci/test_plonky3_application_ic.sh`: Rust/Nim verify-only canister を PocketIC で実行。

## 8. セキュリティ状態

- **experimental**。独立監査なし。full-ZK を主張しない。
- `application::registration` は `StarkSecurityParams::new(..., 127, ...)` と
  `ProvenSecurity::compute_from_proof(...).security_bits() < 127` の拒否で
  「整数の collision cap 127 bits」を強制する（`application.rs:130`–`167`）。
  これは pinned profile の実験的な floor であり、アプリケーション全体の
  soundness / zero-knowledge / 本番 gate ではない（同 `163`–`164` のコメント）。
- 128-bit に対する余裕はない。複数 commitment/opening の union bound、
  multi-target、hash の厳密な bound は未評価であり、主張しない。
- descriptor digest は transcript に束縛されるが、それは「承認済み artifact との
  一致確認」であり、コードの正当性の証明ではない。
- 本番資産用途は **blocked**。独立監査、実 Chromium/PocketIC 計測、Wallet 実 6 AIR
  と台帳 E2E、production 承認が揃うまで enable しない。

## 9. KAT / fixture

| 対象 | 内容 | 実装 |
|---|---|---|
| Sponge KAT | domain 42、message 長 0/1/7/8/9/16/17 の 7 ベクトル（rate−1/rate/rate+1/2rate/2rate+1 を含む） | `application_hash.rs:216`–`280`、`canonical_vectors_match_native_bytes_and_air` |
| Merkle KAT | left `[1,2,3,4]` / right `[5,6,7,8]` と左右反転 | 同上 |
| descriptor golden | テスト用 descriptor（air 17/2）の 273-byte manifest と SHA-256 `2f455a7fea89704dfc65e5e0d21d6bf733c7ac502834c9caa15e2b8b1a71d48b` | `descriptor.rs`、`canonical_manifest_golden_digest` |
| native fixture | `deposit.proof` / `deposit.public` / `spend.proof` / `spend.public` | `examples/plonky3-external-air/examples/fixtures.rs` |
| Browser fixture | `deposit-proof.bin` / `-expected.bin` / `-wrong.bin` / `-manifest.bin`、spend も同様 | `web/plonky3-external-air/smoke.mjs` |
| native cross-check | Browser 生成 proof の manifest 一致・verify・改変/短縮拒否 | `examples/plonky3-external-air-wasm/examples/verify.rs` |
| PocketIC | 上記 proof/public または Browser fixture の正負、unknown/cross AIR、late invalid | `web/plonky3-ic/smoke.cjs` |

fixture の再生成（秘密 witness を含まない。proof 乱数は OS CSPRNG）:

```sh
cargo run --manifest-path examples/plonky3-external-air/Cargo.toml --example fixtures -- <dir>
```

- この profile の fixture は repo に commit されていない。CI/ローカルで生成し、
  `deposit.*` / `spend.*` の SHA-256 を記録する。
- descriptor golden の digest はテスト用 descriptor（air 17/2）のものであり、
  DepositLike/Spend の descriptor digest ではない。実 AIR の digest は
  `source_digest`（`src/` 配下の全 `.rs`）と `dependency_digest`（共有
  AIR/gadget source と Cargo manifest/lock の合成）に依存するため、artifact
  ごとに `inspect` で取得して承認値と照合する。
- 旧 identity（`0x50330002` / 1、`0x50330002` / 2、`0x50330003` / 3）で生成した
  fixture は現行 profile の fixture として再利用しない。本 cutover 後に
  proof/public/fixture を再生成する。

## 10. 既知の限界・未実装（この文書の範囲外）

本仕様は 2026-12-04 時点のソースと実行記録を反映する。以下は残存する制限・
未実施項目である（実装済みの不整合は修正済み）。

- `source_digest` は `examples/plonky3-external-air/src/` 配下の全 `.rs` を
  パス順・長さ前置で hash する（`build.rs`）。`dependency_digest` は
  `Cargo.lock` 単独ではなく、`rustcrypto-ffi` の Cargo manifest/lock と共有
  AIR/gadget/profile/codec/descriptor source をラベル付き・長さ前置で hash
  した合成値である。rustcrypto-ffi の helper 実装自体は descriptor digest
  だけでなく bundle の SHA-256 と lock でも pin する。
- `rustcrypto_plonky3_app_max_proof_len` は登録 AIR の descriptor
  `limits.max_proof_bytes` の最大値（現在は 1 MiB）。より小さい AIR だけを
  登録する app では小さい値になる。
- `Spend::decode_witness` は `WITNESS_BYTES` と一致しない入力を
  `InvalidLength` で拒否する。`DepositLike` も `decode_limbs` が exact length を
  要求する。`application::prove` 経由では descriptor の `validate_witness` が
  先に検査する。
- 実 Chromium / PocketIC / native benchmark の記録は
  [benchmarks-plonky3-application](../engineering/benchmarks-plonky3-application.md)
  に固定した。性能・proof サイズ・ICP instructions の目標は未達である。
- `direction=2`（witness と trace の両方）、honest な `dummy=1` path、
  `tag_0 == tag_1`、金額 overflow/underflow、Deposit row 127 receipt の単離負例は
  実装済み。残る未検証項目は Merkle padding row / 未使用 lane / depth 短縮、
  Deposit row 1 commitment 全 limb、Spend padding row、`registration` の実 AIR
  shape 差し替え（coverage doc 参照）。
- 性能・proof サイズ・ICP instructions の数値目標は未達だが、ユーザー方針により
  ベストエフォート（機能 gate にしない）。
- 独立監査、full-ZK の評価、union bound/multi-target の評価は未実施。

## 11. 外部 consumer 契約

外部 consumer は rustcrypto-ffi のコピーや `descriptor.rs` のローカル patch を
保持せず、公開 Rust crate を Cargo git dependency として直接利用する。

### 11.1 依存と固定

```toml
[dependencies]
rustcrypto-ffi = { git = "https://github.com/dumblepy/nim-rustcrypto.git", rev = "<full-release-commit-sha>", default-features = false, features = ["plonky3"] }
```

- consumer の committed `Cargo.lock` が release commit を固定する。ライブラリ
  自身の `Cargo.lock` は consumer の解決を固定しない。
- native prover は `plonky3`、native verifier は `plonky3-verify-only`、
  browser/Worker adapter は `plonky3-web` を要求する。`minimal` は共有
  SHA-256/status 面との併用に使う。
- 通常の `plonky3` は固定 AIR registry を含まない。固定 v1 を直接使う consumer
  は `examples/plonky3-legacy-air` を明示的に利用する。新しい consumer は
  自分の AIR を実装し、legacy package に依存しない。
- build/test は `--locked` で実行する。offline 検証は事前 fetch 済みの Cargo
  cache を使い、未取得依存を暗黙にネットワーク取得しない。
- path source、`[patch]`、`[replace]`、vendor、submodule は外部 Git consumer
  gate で拒否する。公開されていないローカル commit は
  `ci/test_plonky3_fresh_air_consumer.sh` で検証し、Git gate の代用にしない。
- native と WASM の各 manifest/lock（または単一 workspace lock）で、同一の
  Git source/SHA と p3 依存が解決されることを検査する。

### 11.2 責務境界

- profile id/revision、manifest/envelope offset、上限、canonical encoding、
  digest 長、公開定数はライブラリを正本とし、consumer は公開定数を import
  する。手書きの数値複製を正本にしない。
- AIR identity（`air_id` / `air_revision`）、AIR 制約、public/witness schema、
  domain、アプリケーション固有データ形式、永続化、consumer 固有の C ABI
  symbol は consumer が所有する。
- 外部 AIR の digest / artifact / fixture は consumer が生成し、承認値と照合
  する。ライブラリに consumer 固有の domain、AIR、schema、クライアント定数を
  追加しない。
- DepositLike / SpendLike は `examples/plonky3-external-air` が所有する
  **example AIR** であり、library の標準 AIR ではない。consumer はこの型を
  移植せず、自分の statement / schema を定義する。
- 新しい AIR の追加・変更は、library のソース変更、固定 ID 追加、Nim の
  case 分岐追加、example bundle の再配布を要求しない。必要な再コンパイルは
  consumer の prover / verifier に限定される。
- 旧 proof/public の変換・移行は提供しない。cutover 前の proof/public は
  新 identity として受理せず、consumer 側で再生成する。
- `examples/plonky3-external-air` は consumer 実装の参照例であり、consumer 固有
  実装を upstream へ移植する対象ではない。

### 11.3 独立 consumer の受入

- 既存 example と異なる AIR ID / revision / public schema を持つ小規模 AIR
  （test 専用 `0x7000_0001` / revision 7）を、library の `src/` を変更せず
  consumer crate に実装した。
- 同じ `ApprovedAir` / `ProverAir` 経路で Rust native、consumer-owned
  C ABI/bundle、Nim verify-only を動作させ、unknown AIR、別 revision、
  改変 proof、wrong public を拒否することを確認した。
- `ci/test_plonky3_fresh_consumer_web.sh` は headless Chromium で real WASM
  proof を生成し、native Rust / Nim verify-only / WASM verifier の相互運用、
  wrong public / wrong AIR / wrong revision / digest mismatch / tamper /
  entropy failure を検査する。
- `ci/test_plonky3_external_git_consumer.sh <full-sha>` は公開 Git commit を
  `--locked` / `--locked --offline` で out-of-tree consumer に解決し、native /
  verify-only / Nim verify-only を検査する。ローカル未公開 commit の代用には
  しない。
- prove build と verify-only build を分け、後者に prove export、witness
  decoder、prover entropy import がないことを native / wasm artifact で監査する。
- Nim は manifest resolver 経由で consumer archive をリンクし、`--passL` を
  使用しない。provider cap は global cap 以下を必須とし、identity は exact
  equality で照合する。
- 実行結果と未確定項目は [ADR-0109](../adr/ADR-0109-plonky3-air-framework-ownership.md)
  の Verification status に記録する。実行していない test を成功扱いしない。

### 11.4 Release gate commands

```sh
# library package / dependency / standard archive boundary
bash ci/test_plonky3_framework_boundary.sh <out>

# out-of-tree consumer at a published full commit SHA
bash ci/test_plonky3_external_git_consumer.sh <full-sha> <out>

# real WASM execution (headless Chromium) and verify-only artifact audit
bash ci/test_plonky3_fresh_consumer_web.sh <out>

# independent legacy package regression (fixed v1 native / WASI / web / Nim)
bash ci/test_plonky3.sh <out>

# application / example / fresh consumer aggregate
bash ci/test_plonky3_application.sh <out>
```

結果、対象 SHA、SKIP 理由は release notes と ADR-0109 に記録する。特に
`ci/test_plonky3_external_git_consumer.sh` は公開 commit を要求し、
`ci/test_plonky3_fresh_consumer_web.sh` は wasm-bindgen 0.2.129 と Playwright
Chromium を要求する。
