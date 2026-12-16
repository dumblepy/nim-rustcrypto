# H0b: BLS12-381 scalar-field hash candidate comparison（#124）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


対象: Branch 124（Groth16/BLS12-381 の Poseidon / Merkle32 / PRF gadget 移植）の
H0b（候補比較）。日付: 2026-12-10。

状態: **調査・候補評価のみ。採用・承認・実装ではない。** 本ファイルは hash 実装、
依存追加、Cargo/Nim の変更、profile 承認、production 利用可否の記録ではない。

## 1. Scope and non-claims

- 事実確認と比較のみ。候補・native 実装・generic gadget の存在は profile 承認の
  根拠にならない。
- **#123 の HP-5（BLS12-381 `Fr` hash）は unsupported のまま**。H0c の後継 ADR と
  maintainer の明示承認まで supported / approved と扱わない。ADR-0113 の blocked /
  条件付き不採用を本ファイルで解除しない。
- 特定の hash parameter、PRF、wire/API、production 利用を承認しない。
- 単一 `Fr` digest の generic collision bound は約 127.5 bit であり、厳格 128-bit を
  自動的に満たさない。Poseidon の 128-bit 主張は profile・round 数・capacity・解析に
  依存する。本ファイルは 128-bit を保証しない。
- 監査は実在文書を確認した場合だけ引用する。constraint 数は出典付きの確認値だけを
  記し、自前測定は行っていないため原則 `NOT MEASURED` とする。
- Merkle32 の depth/domain、PRF の keyed construction、wire/API は H0c/H2/H3 の範囲
  であり、本ファイルでは比較しない。

## 2. Candidate comparison table

| candidate / exact profile | URL(s) | pinned version / commit | license / MSRV | parameter provenance | independent KAT / vector | audit scope / findings | R1CS gadget availability | WASM | constraint count / performance | security bound / caveats | adoption blockers |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Neptune / Filecoin Poseidon**。Poseidon（Poseidon2 ではない）、BLS12-381 `Fr`、`t=3`（rate 2 / capacity 1）、`R_F=8`、`R_P=55`、`alpha=5`、MerkleTree domain tag `2^arity-1=3`。native sponge + bellpepper R1CS。 | https://github.com/lurk-lab/neptune<br>https://spec.filecoin.io/algorithms/crypto/poseidon | crates.io `neptune 13.0.0`（2023-11-08）。repo HEAD `b06f03c5abcb6ff72625349572b21241956d55df`（Cargo 14.0.0、2025-03-10、未 publish）。 | MIT OR Apache-2.0。MSRV 1.83.0（HEAD）/ 1.66.1（13.0.0）。 | Filecoin Poseidon spec（BLS12-381 `Fr`、`M=128`、`t=3`）+ Grain LFSR。Neptune は `PoseidonConstants::new()` で実行時に定数を生成。固定 constants ファイルではない。 | 上流 `poseidon.rs` の `hash_values` に arity 2/4/8/11/16/24/36 の回帰 vector あり。独立実装との公開 KAT は **NOT VERIFIED**。 | ADBK Consulting「Poseidon in Filecoin」2020-06-03。permutation パラメータ、optimized/unoptimized 一致、circuit と native の一致を確認。hash 設計・padding・round constant bit order 等の指摘は修正済み。2020 年・Filecoin scope であり、本 repo の pinned HEAD/API/profile を監査したものではない。 | **YES**。`circuit2::poseidon_hash_allocated` / `poseidon_hash_num`、bellpepper-core `ConstraintSystem`。`ff::PrimeField` 汎用、test は `blstrs::Scalar`。 | **NOT VERIFIED**。circuit は `std` feature、bellpepper/blstrs の wasm32 build は repo で未確認。 | 上流 `circuit2.rs` test: arity 2 standard で 237 base + 1 output = **238 R1CS constraints**（著者測定ではなく上流テスト値）。性能は **NOT MEASURED**。 | 単一 `Fr` digest。generic collision 約 127.5 bit、preimage 約 255 bit。Filecoin の 128-bit 主張はこの profile のもの。PQ/side-channel は保証しない。 | `blstrs::Scalar` と arkworks `ark_bls12_381::Fr` の型橋渡しが必要。H0c で exact profile/domain/padding を承認する必要。独立 KAT、WASM、HEAD への audit mapping が未了。 |
| **ark-crypto-primitives 0.5.x / 0.6.x Poseidon sponge / R1CS**。generic Poseidon sponge。BLS12-381 `Fr` 用の **production default parameter set は同梱されない**。0.5.0 の test-only BLS Fr default は rate 2: `alpha=17`、`R_F=8`、`R_P=31`、rate 3: `alpha=5`、`R_F=8`、`R_P=56`。 | https://github.com/arkworks-rs/crypto-primitives<br>https://docs.rs/ark-crypto-primitives/0.5.0<br>https://crates.io/crates/ark-crypto-primitives | `0.5.0`（2024-10-28、**2026-12-09 に yank**）。同日に `0.5.1` / `0.6.1` が publish（非 yank）、`0.6.0` は yank。 | MIT/Apache-2.0。`rust-version` なし（MSRV **NOT VERIFIED**）。 | `PoseidonConfig`（full/partial rounds、alpha、ARK、MDS、rate、capacity）を呼び出し側が供給。BLS Fr の `PoseidonDefaultConfig` 実装は `src/sponge/test.rs` の `#[cfg(test)]` のみ。parameter の生成方法・domain/padding は profile として未定義。issue #131 が merkle test パラメータの生成方法と field 不一致を指摘。 | `test_poseidon_sponge_consistency` は test パラメータの固定出力を持つが、独立 KAT ではない。独立 KAT は **NOT FOUND**。 | **NONE FOUND**。README は「academic proof-of-concept prototype ... not received careful code review ... NOT ready for production use」と明記。yank 理由は crates.io に message なし。0.6.0→0.6.1 のコード差分は `merkle_tree` の検証修正（範囲外 leaf index、malformed multi-proof）で、Poseidon 本体の変更ではないことを crate 差分で確認。0.5.0→0.5.1 の Poseidon 差分は **NOT VERIFIED**。 | **YES**。`sponge::poseidon::constraints::PoseidonSpongeVar<F>`、`ark-r1cs-std` の `FpVar`。ただし exact parameter set は呼び出し側責任。 | **NOT VERIFIED**。`no_std` 対応。wasm32 build は未確認。 | **NOT MEASURED**。parameter 依存。 | 単一 `Fr` digest の generic bound は同じ。parameter/domain/padding が未承認のため、security level を主張できない。 | 0.5.0 が yank。0.5.1 は非 yank だが Poseidon 差分・監査・parameter 承認が未確認。BLS Fr の承認済み parameter set がない。domain separation/padding/arity の規範がない。監査なし。0.6.1 は arkworks 0.6 系で、本 repo の 0.5 系からの移行が必要。 |
| **HorizenLabs Poseidon2**。`zkhash 0.2.0` の Poseidon2 permutation/compression。BLS12-381 `Fr`。2-to-1 は `t=3`、`d=5`、`R_F=8`、`R_P=56`。`t=2/4` は `R_P=56`、`t=8` は `R_P=57`。 | https://github.com/HorizenLabs/poseidon2 | crates.io `zkhash 0.2.0`（2024-07-05）。repo HEAD `055bde3f4782731ba5f5ce5888a440a94327eaf3`（2024-11-25）。 | MIT OR Apache-2.0。`rust-version` なし、edition 2018（MSRV **NOT VERIFIED**）。 | repo の `poseidon2_rust_params.sage` が `p=BLS12-381`、`t=3`、`SBOX=0` で Grain LFSR により生成。upstream default であり、標準化団体の profile ではない。 | `poseidon2.rs` の `kats()` に BLS12 の t=2/3/4/8 の固定出力あり。同一実装の自己回帰 vector。独立 KAT は **NOT FOUND**。 | **NONE FOUND**。Poseidon2 論文（eprint 2023/323）は設計・解析であり、この repo の実装監査ではない。 | **NONE**。plain implementation のみ。constraints module / ark-r1cs-std 接続なし。 | **NOT VERIFIED**。pure Rust だが `std`/`lazy_static` 依存。wasm build 未確認。 | **NOT MEASURED**（gadget がないため R1CS 制約数なし）。 | Poseidon2 の設計主張。単一 `Fr` digest の generic bound は同じ。compression mode と sponge mode の区別が必要。 | R1CS gadget がない。監査なし。repo は 2024 以降更新なし。profile/API が Filecoin Poseidon と異なる。ark-ff 0.4 / halo2 0.1-beta 系の依存を持つ。 |
| **Dusk Poseidon252**。`dusk-poseidon 0.44.0` の Poseidon/Hades + SAFE sponge。BLS12-381 `Fr`。width 5、`R_F=8`、`R_P=60`、`alpha=5`、340 round constants、Cauchy MDS。`Domain::{Other, Merkle2, Merkle4, Encryption}`。 | https://github.com/dusk-network/Poseidon252<br>https://crates.io/crates/dusk-poseidon | crates.io `0.44.0`（2026-10-08）。repo HEAD `2a51aa45c0a444a9e755f86db69fc722cec949c5`（2026-10-11）。 | MPL-2.0。MSRV 1.96.1、edition 2024。 | Dusk の Hades パラメータ（width 5、8 full + 60 partial、340 constants）と SAFE sponge。Filecoin の `t=3` / `R_P=55` とは別 profile。 | `hades.rs` に 3/4/5/6/8/10 入力の固定出力あり。由来はファイル内に明記されず、独立 KAT は **NOT VERIFIED**。 | JP Aumasson「BLS & Hash Cryptographic Review」2024-07。Dusk の BLS signatures と hash（Poseidon252, SAFE）の実装一貫性を監査。軽微な指摘のみで修正済みと Dusk が公表。2024 年・Dusk profile/PLONK gadget の監査であり、本 repo の R1CS/0.44.0 を監査したものではない。 | **NO**。`HashGadget` は `dusk-plonk` の `Composer` 向け PLONK gadget。R1CS gadget ではない。R1CS で使うには新しい gadget が必要。 | **NOT VERIFIED**。crate は wasm/no_std category を持つが、本 repo の target での build は未確認。 | 上流 `tests/hash.rs`: 4 入力 digest で **655 PLONK gates**、truncated で **743 gates**（R1CS constraints ではない）。性能は **NOT MEASURED**。 | 単一 `Fr` digest。SAFE sponge と domain separation を使用。MDS パラメータの弱さ指摘（issue #237）は監査で否定され close。128-bit を本 repo 向けに保証しない。 | PLONK-only で R1CS 再利用不可。profile が Dusk 固有。MPL-2.0 の license policy 確認が必要。監査は 2024 年で pinned 0.44.0 より前。独立 KAT 未確認。 |
| **SHA-256**（`ark-crypto-primitives` の `crh::sha256` + `constraints::Sha256Gadget`）。byte-oriented、256-bit digest（32 bytes）。BLS12-381 `Fr` は constraint field。 | https://docs.rs/ark-crypto-primitives/0.5.0/ark_crypto_primitives/crh/sha256/index.html<br>https://csrc.nist.gov/pubs/fips/180-4/upd1/final | `ark-crypto-primitives 0.5.0`（yank）/ `0.6.1`（2026-12-09）。 | MIT/Apache-2.0。`rust-version` なし（MSRV **NOT VERIFIED**）。 | FIPS 180-4 の固定定数。parameter なし。padding は SHA-256 標準。 | NIST CAVP / FIPS 180-4 の独立 vector が利用可能。gadget test は RustCrypto `sha2` と比較。**独立 KAT あり**（primitive レベル）。 | SHA-256 primitive は標準化・長期解析済み。arkworks の `Sha256Gadget` 実装の監査は **NONE FOUND**。arkworks README の「not production ready」警告が gadget にも及ぶ。 | **YES**。`Sha256Gadget<F>`、`DigestVar`（32 bytes）。`ark-r1cs-std` の `UInt8`/`UInt32` を使用。 | **NOT VERIFIED**。`no_std` 対応だが wasm build 未確認。 | **NOT MEASURED**。byte-oriented で block ごとに多数の制約が必要（Poseidon より大きいという定性評価のみ）。 | full 256-bit digest で collision 約 128 bit、preimage 約 256 bit。`Fr` に切り詰める場合は bound が下がる。単一 field digest ではないため wire/API が別。 | 別 profile / 別 wire / 別 API が必要。32-byte digest を単一 `Fr` として返せない。制約コストが大きい。gadget 監査なし。0.5.0 yank。 |

## 3. Candidate-by-candidate notes

### 3.1 Neptune / Filecoin Poseidon

- 正確な profile は Filecoin spec の BLS12-381 `Fr`、`M=128`、`t=3`（2:1 Merkle）。
  `round_numbers_base(2)` は `R_F=8`、`R_P=55` を返し、`HashType::MerkleTree` の
  domain tag は `2^arity-1`（arity 2 では `3`）。
- native と R1CS は同一 repo。`circuit2` は bellpepper R1CS API で `ff::PrimeField`
  汎用、test は `blstrs::Scalar`。arkworks `ark_bls12_381::Fr` は `ff::PrimeField`
  ではないため、「同じ数学的 field」でも「同じ Rust 型/API」ではない。H0c で型橋渡し・
  serialization・constraint system の互換性を確認する。
- constants は `PoseidonConstants::new()` が Grain LFSR で実行時生成する。H0c では
  generator commit、入力（field bit length、t、R_F、R_P、domain）、再現性を固定する。
  上流 test の 238 constraints は arity 2 standard（237 base + 1 output）で、入力
  allocation を含まない。Merkle32/PRF 全体は未測定。
- 監査は 2020 年の Filecoin Poseidon に対するもので、pinned HEAD `b06f03c` との
  差分監査ではない。独立 KAT も未確認であり、上流回帰 vector と ADBK の
  circuit/native 比較以上のこと（第三者の canonical KAT）を確認していない。

### 3.2 ark-crypto-primitives 0.5.x Poseidon

- 0.5.0 の `PoseidonSponge` は full/partial rounds、alpha、ARK、MDS、rate、
  capacity を `PoseidonConfig` で受け取る generic sponge。R1CS は
  `PoseidonSpongeVar` があり、native と gadget の両方が利用可能。
- **production 用の BLS12-381 `Fr` default parameter は同梱されない。**
  `PoseidonDefaultConfig<4> for FrConfig` は `src/sponge/test.rs` の
  `#[cfg(test)]` にのみ存在し、test default は rate 2 で `alpha=17`、`R_F=8`、
  `R_P=31`（Filecoin の `t=3` / `R_P=55` とは異なる）。generic gadget の存在を
  parameter 承認と読み替えない。issue #131 も test パラメータの生成方法と field
  不一致を指摘しており、H0c で独立再生成・KAT が必要。
- 0.5.0 は 2026-12-09 に yank された。同日に 0.5.1 と 0.6.1 が publish され、
  0.6.0 は yank された。0.6.0→0.6.1 のコード差分は `merkle_tree` の検証修正
  （範囲外 leaf index、malformed multi-proof）。crates.io は yank message を
  公開していない。この yank が Poseidon 本体の脆弱性を意味するかは **NOT VERIFIED**。
  0.5.0 を新規に crates.io から pin することはできない。0.5.1 は非 yank で
  arkworks 0.5 系のまま利用できる可能性があるが、0.5.0 との Poseidon 差分・
  監査・parameter 承認は **NOT VERIFIED**。0.6.1 は arkworks 0.6 系で、
  本 repo の 0.5 系とは別世代のため dependency 移行と再検証が必要。
- README は「academic proof-of-concept prototype」「not received careful code review」
  「NOT ready for production use」と明記している。監査文書は **NONE FOUND**。

### 3.3 HorizenLabs Poseidon2

- `zkhash 0.2.0` は Poseidon2 の native permutation/compression を提供する。
  BLS12-381 `Fr` の 2-to-1 は `t=3`、`d=5`、`R_F=8`、`R_P=56` で、Filecoin
  Poseidon の `t=3` / `R_P=55` とは round 数が異なる。compression mode は
  sponge mode と別 API。
- `poseidon2_rust_params.sage` は `p=BLS12-381`、`t=3`、`SBOX=0` で Grain LFSR に
  より定数を生成する。upstream default であり、標準化団体の profile ではない。
- R1CS gadget は **NONE**。plain implementation のみで、`ark-r1cs-std` 等の
  constraints module を持たない。Groth16/BLS12-381 で使うには R1CS gadget の
  新規実装が必要で、「既存 gadget の再利用」には該当しない。
- 監査は **NONE FOUND**。Poseidon2 論文（eprint 2023/323）は設計・解析論文で
  あり、この repo の実装監査ではない。BLS12 の `kats()` も同一実装の自己回帰
  vector で、独立 KAT は未確認。
- repo は 2024-11 以降更新がなく、依存は ark-ff 0.4 / halo2 0.1-beta 系で、
  本 repo の arkworks 0.5/0.6 とは別世代である。

### 3.4 Dusk Poseidon252

- `dusk-poseidon 0.44.0` は BLS12-381 `Fr` の Poseidon/Hades + SAFE sponge。
  width 5、8 full + 60 partial、340 constants、Cauchy MDS。`Domain` で
  Merkle2/Merkle4/Other/Encryption を分離する。Filecoin の `t=3` profile とは
  別物であり、同じ「Poseidon over BLS Fr」でも parameter 互換はない。
- gadget は `dusk-plonk` の `Composer` を使う PLONK gadget で、R1CS gadget では
  ない。Groth16/BLS12-381 の R1CS にそのまま再利用できず、上流 test の 655/743 も
  PLONK gates であって R1CS constraints ではない。
- 監査は JP Aumasson 2024（BLS & Hash Cryptographic Review）。Dusk の
  Poseidon252/SAFE の実装一貫性を確認した独立監査だが、2024 年で pinned 0.44.0
  （2026-10）より前であり、本 repo の R1CS/profile を監査したものではない。
  H0c では audit 対象 commit と 0.44.0 の差分確認が必要。
- 独立 KAT は未確認（`hades.rs` の固定出力は上流回帰 vector）。MPL-2.0 は
  file-level copyleft であり、本 repo の license policy との適合確認が必要。
  採用可否の法的判断は本ファイルでは行わない。

### 3.5 SHA-256（byte-oriented R1CS hash）

- `ark-crypto-primitives` の `crh::sha256` は native SHA-256 と
  `Sha256Gadget`（`DigestVar` 32 bytes）を提供する。BLS12-381 `Fr` は
  constraint field であり、SHA-256 自体の field ではない。
- FIPS 180-4 / NIST CAVP の独立 vector が利用でき、primitive の KAT は強い。
  gadget の test は RustCrypto `sha2` と比較している。
- ただし byte-oriented であり、32-byte digest を単一 `Fr` として返す API では
  ない。採用時は hash profile、wire format、public input、padding/domain を
  別に定義し、Poseidon の `Wire -> Wire` と同一 API にしない。
- gadget 実装の監査は **NONE FOUND**。SHA-256 primitive の標準化・解析と
  arkworks gadget の実装品質は別で、README の「not production ready」警告は
  gadget にも及ぶ。
- 制約数は未測定。byte-oriented で block ごとに多数の制約を要し、Poseidon より
  大きいという定性評価以上は主張しない。

### 3.6 その他（screened only）

- `light-poseidon 0.5.0`（Apache-2.0）は README 上、事前生成 parameter が
  BN254 のみで、BLS12-381 用の parameter bundle を持たない。R1CS gadget も
  確認できない。本 repo の BN254 用依存を BLS に流用する根拠にならないため、
  比較表の候補には進めない。
- `ark-sponge` は archive 済みで、現行は `ark-crypto-primitives` に統合済み。
- これ以外の BLS12-381 `Fr` Poseidon 実装は、native + exact R1CS + 独立 KAT +
  監査を同時に満たすものを確認できなかった（**NOT FOUND**）。

## 4. Comparison / recommendation matrix

### 4.1 Comparison matrix

| candidate | native BLS12-381 Fr | exact R1CS | independent KAT | audit | byte-oriented | PLONK-only |
|---|---|---|---|---|---|---|
| Neptune / Filecoin | YES | YES（bellpepper、field 型は `blstrs`） | NOT VERIFIED（上流回帰 vector のみ） | YES（ADBK 2020、scope caveat） | NO | NO |
| ark-crypto-primitives | YES（generic） | YES（`FpVar`、exact parameter 未承認） | NOT FOUND | NO（README が non-production と明記） | NO | NO |
| HorizenLabs Poseidon2 | YES | NO | NOT FOUND（自己 KAT のみ） | NONE FOUND | NO | NO（native-only） |
| Dusk Poseidon252 | YES | NO | NOT VERIFIED（上流固定値のみ） | YES（JP Aumasson 2024、scope caveat） | NO | YES |
| SHA-256 | YES（constraint field） | YES（`Sha256Gadget`） | YES（NIST CAVP/FIPS） | primitive は標準・解析済み。gadget は NONE FOUND | YES | NO |

補足: Neptune の R1CS は数学的 field は一致するが Rust 型が `blstrs::Scalar` で
arkworks と別。ark-crypto-primitives は arkworks 型だが exact parameter が未承認。
HorizenLabs は native-only、Dusk は PLONK-only で、どちらも R1CS には新規実装が
必要。SHA-256 は byte-oriented で API が別。

### 4.2 Byte-oriented / PLONK-only / summary

- **byte-oriented（別 profile / wire / API が必要）**: SHA-256 のみ。32-byte digest を
  単一 `Fr` として扱わず、public input・serialization・domain を別に定義する。
- **PLONK-only（R1CS に再利用不可）**: Dusk Poseidon252。native-only: HorizenLabs
  Poseidon2。どちらも Groth16/BLS12-381 の R1CS には新規 gadget が必要。
- **native + R1CS の両方**: Neptune / Filecoin と ark-crypto-primitives。ただし
  Neptune は field 型、ark は parameter/audit が blocker。
- 同じ BLS12-381 `Fr` でも Filecoin（t=3, R_P=55）、ark test default（rate 2,
  alpha=17, R_P=31）、HorizenLabs Poseidon2（t=3, R_P=56）、Dusk（width 5,
  R_P=60）はすべて別 profile。相互流用・BN254 変換・round 削減は禁止。
- 監査と native/R1CS の両方を持つのは Neptune のみだが、field 型と audit の時点差が
  残る。Dusk は監査を持つが PLONK-only。どの候補も H0c の全 gate は満たさない。

## 5. Minimum evidence required before H1（H0c gate）

H1 に進む前に、後継 ADR（H0c）で最低限次を固定・承認する。一つでも欠ける場合は
H1 を BLOCKED のままとする。

1. **Exact profile / revision**: profile ID、revision、field modulus、width /
   rate / capacity、S-box、`R_F` / `R_P`、MDS / ARK 生成方法、arity、padding、
   domain separation、output 形式（単一 `Fr` か typed digest か）、byte framing。
2. **Constants provenance**: 生成 script / LFSR seed / 入力パラメータ / commit を
   固定し、第三者が同じ定数を再生成できること。実行時生成なら generator commit と
   再現手順を pin する。BN254 定数の変換・流用をしない。
3. **Native / R1CS equality**: 同一 parameter・domain・padding で native と
   gadget が一致すること。arity 0/1/2/境界、0/1/p-1、Merkle node/leaf domain を
   含む vector、constraint 数の実測、S-box/MDS/output binding の negative test。
4. **Independent KAT**: 上流または第三者が公開した canonical hex。profile /
   revision / 出典 / 入力 / 出力を明記し、Rust native、R1CS gadget、Nim、WASM で
   同一結果を確認する。自己生成 vector だけを independent KAT と呼ばない。
5. **Audit mapping**: 監査対象 commit、scope、finding、修正、残リスクを pinned
   commit に mapping する。監査が古い場合は差分レビューを行い、gadget 監査が
   ない場合はその事実と residual risk を明記する。
6. **Maintainer approval**: H0c ADR で profile と production/staging status を
   承認する。HP-5 の supported への変更、wire/API、RCCIRB1 の revision /
   capability bit を同時に決める。既存 revision 1 を再解釈しない。
7. **Cross-target / resource / dependency evidence**: WASM（実 Chromium Worker）、
   WASI、Nim/FFI、verify-only archive isolation、constraint / PK / proof size、
   resource caps、pinned crate/commit、license、MSRV、arkworks 世代、
   `blstrs`/bellpepper 等の追加依存と archive への影響。未検証 target を PASS と
   しない。

## 6. Recommendation

**本ファイルはどの候補も承認しない。** 現時点で H0c の全 gate を満たす候補は
**存在しない**。したがって H1–H3 は引き続き **BLOCKED** であり、#123 の HP-5 は
**unsupported のまま**とする。採用/non-adoption の最終判断は H0c ADR と
maintainer 承認で行う。

H0c レビューに進める「最も強い候補」は次の 2 つと、別 profile の fallback 1 つ。

1. **Neptune / Filecoin Poseidon（BLS12-381 Fr, t=3, R_F=8, R_P=55）**。強み:
   Filecoin spec の exact profile、native + bellpepper R1CS、ADBK 監査、上流回帰
   vector。Blockers: `blstrs::Scalar` と arkworks の型橋渡し、独立 KAT 未確認、
   2020 年監査の pinned HEAD への mapping、WASM/FFI 未検証。
2. **ark-crypto-primitives 0.5.1 / 0.6.1 Poseidon（arkworks Fr, R1CS）**。強み:
   arkworks 型に直接統合でき、native + `PoseidonSpongeVar` がある。Blockers:
   0.5.0 は yank、0.5.1 の Poseidon 差分と監査は未確認、0.6.1 は arkworks 0.6 系
   への移行が必要。BLS Fr の承認済み parameter set がない（test-only default は
   alpha=17 / R_P=31）、domain/padding 未定義、監査なし。
3. **SHA-256（別 profile / wire / API）**。強み: NIST の独立 KAT、primitive の
   標準化・解析。Blockers: 32-byte digest で Poseidon と API 互換でない、制約
   コスト大、gadget 監査なし、0.5.0 yank。同一 wire に混ぜない。

推奨する H0c の選択肢は、(a) Neptune profile の型橋渡し・独立 KAT・audit mapping、
(b) ark 0.6.1 への exact BLS Fr parameter set・独立 KAT・監査の追加、(c) SHA-256 の
別 profile 承認、(d) いずれも gate を満たさなければ **non-adoption / blocked**、
のいずれかである。実装・依存追加・production 利用は H0c ADR と maintainer 承認の
後に行う。

## 7. References

Access date: 2026-12-10（すべての URL）。

- Branch 124 rule: `.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc`
- ADR-0113: https://github.com/dumblepy/nim-rustcrypto/blob/main/docs/adr/ADR-0113-bls12381-hash-gadget-blocked.md
- ADR-0114: https://github.com/dumblepy/nim-rustcrypto/blob/main/docs/adr/ADR-0114-migration-priority.md
- HP-5 matrix: https://github.com/dumblepy/nim-rustcrypto/blob/main/docs/hash-profiles.md
- Filecoin Poseidon spec: https://spec.filecoin.io/algorithms/crypto/poseidon
- Filecoin spec source: https://github.com/filecoin-project/specs/blob/master/content/algorithms/crypto/poseidon.md
- Neptune: repo https://github.com/lurk-lab/neptune ; Cargo https://github.com/lurk-lab/neptune/blob/main/Cargo.toml ; circuit2 https://github.com/lurk-lab/neptune/blob/main/src/circuit2.rs
- Neptune round numbers https://github.com/lurk-lab/neptune/blob/main/src/round_numbers.rs ; audit https://github.com/lurk-lab/neptune/blob/main/poseidon-in-filecoin-final-report.pdf ; crates.io https://crates.io/crates/neptune
- ark-crypto-primitives repo: https://github.com/arkworks-rs/crypto-primitives
- ark-crypto-primitives 0.5.0: https://docs.rs/ark-crypto-primitives/0.5.0
- ark-crypto-primitives 0.5.0 Poseidon constraints: https://github.com/arkworks-rs/crypto-primitives/blob/v0.5.0/crypto-primitives/src/sponge/poseidon/constraints.rs
- ark-crypto-primitives 0.5.0 Poseidon traits: https://github.com/arkworks-rs/crypto-primitives/blob/v0.5.0/crypto-primitives/src/sponge/poseidon/traits.rs
- ark-crypto-primitives test-only BLS Fr default: https://github.com/arkworks-rs/crypto-primitives/blob/v0.5.0/crypto-primitives/src/sponge/test.rs
- ark-crypto-primitives issue #131: https://github.com/arkworks-rs/crypto-primitives/issues/131
- crates.io ark-crypto-primitives 0.5.0: https://crates.io/crates/ark-crypto-primitives/0.5.0
- crates.io ark-crypto-primitives 0.6.1: https://crates.io/crates/ark-crypto-primitives/0.6.1
- ark SHA-256 gadget: https://github.com/arkworks-rs/crypto-primitives/blob/v0.5.0/crypto-primitives/src/crh/sha256/constraints.rs
- HorizenLabs Poseidon2: https://github.com/HorizenLabs/poseidon2
- zkhash 0.2.0: https://crates.io/crates/zkhash
- HorizenLabs BLS12 instance: https://github.com/HorizenLabs/poseidon2/blob/main/plain_implementations/src/poseidon2/poseidon2_instance_bls12.rs
- Poseidon2 paper: https://eprint.iacr.org/2023/323
- Dusk Poseidon252: https://github.com/dusk-network/Poseidon252 ; Hades https://github.com/dusk-network/Poseidon252/blob/master/src/hades.rs ; gadget test https://github.com/dusk-network/Poseidon252/blob/master/tests/hash.rs
- Dusk audits https://dusk.network/audits/ ; JP Aumasson 2024 https://github.com/dusk-network/audits/blob/main/core-audits/2024-07_dusk-bls-and-hash_jp-aumasson.pdf ; crates.io https://crates.io/crates/dusk-poseidon
- FIPS 180-4: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
- light-poseidon: https://github.com/Lightprotocol/light-poseidon
