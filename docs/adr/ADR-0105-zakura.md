# ADR 0105 — 独立 `zakura` ZKP namespace（Pasta/Vesta IPA / Zakura Common 4.0.0）

状態: **Accepted（opt-in experimental namespace として実装済み。production / real-asset は blocked）**

日付: 2026-12-08

関連:

- Branch 105 ルール
  `105-設計実装-zakura-zkp-namespace追加pastaipazakura-commonudonbento活用汎用回路browser-wasmicp`
- [docs/zakura.md](../zakura.md)（公開 API・規範 wire/profile）
- [ADR 0097](ADR-0097-per-algorithm-ffi-archives.md)（方式別 archive 分割）
- [docs/halo2-ipa.md](../halo2-ipa.md)（既存 Halo2 IPA / BN254。別 profile）
- [docs/zkp-dependencies.md](../zkp-dependencies.md)（依存 crate / license / target）
- [ADR 0101](ADR-0101-plonky3-application.md)（experimental と production gate を
  分離する扱いの参考）

## Context

既存の `Halo2IpaBn254` は `halo2-axiom` 0.5.3 の BN254 / IPA / Blake2b
profile を実装しており、`RCH2IP*` の wire format、BN254 `Fr`、Poseidon2
circuit、外部回路 registry、wasm / ICP の実績を持つ。これは Zcash 由来の
Pasta/Vesta 実装ではない。

Zakura Common は Zcash エコシステムの Halo2/Pasta 実装（`zakura-halo2-proofs`、
`zakura-halo2-gadgets`、`zakura-halo2-poseidon`、`zakura-pasta-curves` など）を
公開している。Branch 105 の目的は、既存 BN254 IPA を置き換えたり内部を
最適化したりすることではなく、アプリが `Zakura.prepare / prove / verifyPinned`
として選択できる **独立した transparent ZKP backend** を追加することである。

検討時点で、次の制約が判明した。

1. Pasta/Vesta の proof・VK・PK・field encoding は BN254 と互換ではない。
   BN254 IPA の API/wire に相乗りすると、既存 profile の意味が壊れる。
2. upstream `zakura-halo2-proofs` 4.0.0 は `Params::write/read` を公開するが、
   `VerifyingKey` / `ProvingKey` の公開 serialization API を持たない。
3. upstream は native 向け `multicore`（`maybe-rayon/threads`）と wasm 向けの
   portable serial path を持つ。既存 `full` build の `halo2-axiom` も native で
   `multicore` を有効化するため、feature unification を明示的に扱う必要がある。
4. 既存 `full` feature に追加すると、既定 archive・wasm 配布物・既存方式の
   非回帰条件を変えてしまう。

本 ADR は、Branch 105 の Phase 1–2 で実装した範囲（profile/codec/組み込み
回路/handle/ C ABI/Nim API）に対する設計判断を記録する。Phase 3–6 の未実装
項目は [後述](#phase-36-の未実装項目と-blocked-状態) のとおり blocked である。

## Upstream revision pin

`rustcrypto-ffi/Cargo.lock` で crates.io の以下を固定する。vendored patch は
ない。

| 項目 | 値 |
|---|---|
| `zakura-halo2-proofs` | 4.0.0、checksum `75017874a7c0e2f8f1ffacf5b68ca96951cd4e470f2eb9aa3822becb19453d25` |
| `zakura-halo2-gadgets` | 4.0.0、checksum `bef6f7773ca5b921daadbe5e9af0c9f79cfcadf06d32ed064f40df2ed852ba59` |
| `zakura-halo2-poseidon` | 4.0.0、checksum `dd0834743e66872b7d4fb793eec6e04792fa4bf8820247ba2a074827dd9e081b` |
| license | MIT OR Apache-2.0 |
| edition | 2024 |
| MSRV (`rust-version`) | 1.97 |
| proofs features | `default-features = false`、`batch`。native のみ `multicore` |
| RNG | `rand` 0.10.1（Cargo alias `rand10`）、`SysRng` → `StdRng` |
| transitive | `zakura-pasta-curves`、`zakura-sinsemilla` など（lock で固定） |

upstream の `zakura-halo2-proofs` は `halo2_proofs` という lib 名を持ち、
既存 `halo2-axiom` とは別 crate である。型・体・transcript を共有しない。

## Decision

1. **独立 namespace を新設する。** Rust は `rust_crypto_ffi::zakura`、C ABI は
   `rustcrypto_zakura_*`、Nim は `rustcrypto/algorithm/zakura`（marker type
   `Zakura`）、raw FFI は `rustcrypto/algorithm/ffi/zakura` とする。既存
   `Halo2IpaBn254` / `Halo2KzgBn254` / BN254 Poseidon の API・ABI・wire・
   fixture は変更しない。
2. **opt-in feature とする。** Cargo feature `zakura` は
   `zakura-halo2-proofs` / `zakura-halo2-gadgets` / `zakura-halo2-poseidon` /
   `rand10` を含意するが、`full` には含めない。既定 archive と wasm 配布物は
   変わらない。Nim umbrella は `-d:rustcryptoZakura` でだけ export する。
3. **独立 profile id と magic を使う。** profile id は `1`
   （`PROFILE_VESTA_IPA`）、codec version は `1`。proof は `RCZKURPF`、
   instances は `RCZKURIN`、params digest の domain は `RCZKURPA`、VK/PK pin の
   domain は `RCZKURVK` / `RCZKURPK`。既存 `RCH2IP*` と相互運用しない。
4. **組み込み回路はコンパイル時固定。** circuit id 1–11（cubic、
   poseidon-preimage、range-u64、value-conservation-2x2、
   merkle-membership-32、range-u128、conditional-select、equality-nonzero、
   note-commitment、nullifier、arbitrary-depth-merkle）を登録する。
   外部回路 ID の下限は `0x1_0000`。外部アプリは `external::ApprovedCircuit`
   + `external_circuit_ffi!` で自 crate の具体型を compile-time 登録できる。
   raw `rustcrypto_zakura_prepare` は外部 ID を引き続き
   `UNSUPPORTED_PROFILE` (27) で拒否し、実行時の回路コードロード経路は
   作らない。
5. **鍵は bounded なプロセス内 handle とする。** upstream に VK/PK
   serialization がないため、非 upstream の鍵 artifact を発明しない。
   `prepare` は `u64` handle（最大 64 個）を返し、`release` で破棄する。
   handle は wire format ではなく、プロセス外へ保存・転送しない。
6. **VK pin は digest で行う。** `vkDigest` を独立配布し、`verifyPinned` /
   `vk_validate_pinned` で照合する。digest は upstream `vk.pinned()` の Debug
   表現・params digest・profile header から導く **プロセス内 pin** であり、
   canonical wire format ではない。永続 artifact の pin には使わない。
7. **status は既存 RustCrypto コードを再利用する。** panic は `catch_unwind`
   で境界外に出さず、不正 proof は `VERIFICATION_FAILED` (8)、pin 不一致は
   `INVALID_VERIFYING_KEY` (23)、未対応 capability は
   `UNSUPPORTED_PROFILE` (27) として返す。
8. **方式別 archive に分離する。** ADR-0097 に従い `tools/archives.json` に
   optional ID `zakura` を追加し、`librust_crypto_ffi_zakura.a` を生成する。
   whole-archive や手動 `--passL` を使わない。
9. **verify-only を明示的な profile とする。** `zakura-verify-only` は
   `zakura` を含意し、keygen で PK を作らず、`prove` は 27 を返す。
   capability bitmask から `ZAKURA_CAP_PROVE` を落とす。

## なぜ BN254 IPA の patch ではなく独立 namespace か

- **曲線・体・transcript が異なる。** Vesta commitment / Pasta `Fp` /
  upstream Blake2b transcript は BN254 `Fr` / `halo2-axiom` の型と交換できない。
  BN254 IPA の `RCH2IPVK` / `RCH2IPPK` / `RCH2IPPF` / `RCH2IPIN` に Pasta の
  値を入れると、既存 verifier の意味が壊れる。
- **既存 profile の非回帰を守る。** BN254 IPA の VK/PK/proof/instances の
  canonical envelope、fixture、ICP/wasm の実績を変更しない。
- **API の誤用を型と magic で防ぐ。** 別 marker type・別 profile id・別 magic
  により、BN254 と Pasta の値が混ざった場合に decode で fail closed する。
- **upstream-first を守る。** 既存 BN254 実装の内部に Pasta 依存を持ち込むと、
  upstream-first の境界が曖昧になり、どちらの profile のコードか説明できなく
  なる。新 namespace は upstream 3 crate を直接呼ぶ薄い adapter に留める。

したがって「既存 BN254 IPA を Zakura crate で置き換える/最適化する」案は
採用しない。

## Architecture

```text
Nim app（-d:rustcryptoZakura）
  └─ rustcrypto/algorithm/zakura（marker type / type-first API）
       └─ rustcrypto/algorithm/ffi/zakura（raw importc + linkRustCryptoArchive）
            ↓ C ABI rustcrypto_zakura_*
rustcrypto-ffi/src/zakura/
  ├─ profile.rs   review 済み profile / circuit 形状 / k・長さ上限
  ├─ codec.rs     canonical BE Fp / proof / instances / digest helper
  ├─ circuits.rs   cubic / poseidon-preimage / range-u64 / u128 / value-conservation / depth-32 Merkle
  ├─ gadget_circuits.rs conditional-select / equality-nonzero / note-commitment / nullifier / arbitrary-depth Merkle
  ├─ external.rs   compile-time ApprovedCircuit adapter + external C ABI macro
  ├─ registry.rs   deterministic keygen / prove / verify / bounded handle / pin
  └─ ffi.rs        caller-owned buffer / fixed-bound one-shot sizing / catch_unwind
        ↓ upstream API を直接利用
zakura-halo2-proofs 4.0.0（IPA / transcript / Params / keygen / prove / verify）
  ├─ zakura-halo2-gadgets 4.0.0（range/gadget 部品）
  └─ zakura-halo2-poseidon 4.0.0（P128Pow5T3, width 3, rate 2）
```

- profile は circuit id / circuit version / `k` 範囲 / instance 列数 / witness
  長の single source of truth である。未知 ID・version 不一致・`k` 範囲外は
  witness/proof の decode 前に拒否する。
- `registry` は決定的な `Params::new(k)` と `keygen_vk` / `keygen_pk` を使う。
  prove は `SysRng` で `StdRng` を seed し、witness の Rust 側コピーを
  `zeroize` する。verify は `SingleVerifier` を使い、RNG を要求しない。
- witness schema は circuit ごとに固定する。cubic / Poseidon は canonical
  BE `Fp`、u64 系は little-endian `u64` である。field の modulus 以上や
  長さ不一致は decode で拒否する。
- instances は canonical `RCZKURIN` envelope で、1 列 1 値（id 1–3）または
  1 列 2 値（id 4）を要求する。
- value-conservation の `domain_tag` は canonical field として decode され
  shape 検査されるが、現在の組み込みゲートは in-circuit で拘束しない。
  認可境界として使うにはアプリ回路での束縛が必要である。

## Archive separation

ADR-0097 の 1 回 build → object provenance 分割に従う。

- `tools/archives.json` に optional ID `zakura` を追加。root は
  `src/zakura/{mod,profile,codec,circuits,registry,ffi}.rs`。
- 配布名は `librust_crypto_ffi_zakura.a`。`librust_crypto_ffi_common.a` と
  `manifest.json` は共通規則に従う。staging staticlib は配布しない。
- `zakura` archive の forbidden prefix は `rustcrypto_halo2_` /
  `rustcrypto_groth16_` / `rustcrypto_plonk_` / `rustcrypto_plonky2_` /
  `rustcrypto_plonky3_` / `rustcrypto_bn254_` / `rustcrypto_poseidon` /
  `rustcrypto_bulletproofs_` / `rustcrypto_lean_`。逆に `halo2_ipa` archive は
  `rustcrypto_zakura_` を forbidden とする。Zakura のみの build に BN254
  Halo2 が混入せず、既存 build に Zakura が混入しないことを `nm` で確認する。
- system link flags は `-lm` と `-lpthread`（native）。wasm は portable
  serial build を使う。
- Nim は `linkRustCryptoArchive("zakura")` と manifest 解決だけを使い、
  consumer に `--passL` や集約 `.a` を要求しない。archive 欠落・checksum
  不一致は fail closed とする。
- `zakura-verify-only` は `prove` root 自体を残したまま（呼ぶと 27）、
  keygen_pk / create_proof のコードパスをコンパイルしない。archive の
  symbol closure は CI で確認する項目であり、本 ADR は「独立監査済み」と
  主張しない。

## Feature unification hazard

native と wasm で upstream の feature 選択が異なる。

- 既存 `halo2-axiom` 0.5.3 は既定で `multicore` を持ち、native では
  `maybe-rayon/threads` を有効化する。vendored copy は wasm のために既定から
  `multicore` を外し、native target で明示的に戻している。
- `zakura-halo2-proofs` の serial path は `maybe-rayon` が並列モードのときに
  コンパイルできない。そこで Cargo.toml は
  `[dependencies]` で `default-features = false, features = ["batch"]`、
  `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` で
  `features = ["batch", "multicore"]` を指定する。
- 結果として native は multicore、wasm32 は portable serial になる。同じ
  profile/wire を使うが、feature 集合の異なる archive を同一リンクに混ぜない。
- `full` は `zakura` を含まないため、既定 build の feature unification は
  変わらない。`full,zakura` と `full,zakura-verify-only` を同時に有効にしない。
- `halo2-axiom` と `zakura-halo2-proofs` は別 crate であり、`halo2_proofs`
  という lib 名の衝突は Cargo の package 解決で区別される。両方を同時に
  link する場合も、C ABI prefix と archive 分離で誤リンクを検出する。

## Alternatives considered

| 案 | 判定 | 理由 |
|---|---|---|
| 既存 BN254 IPA の内部を Zakura crate に差し替える | 不採用 | 曲線・体・transcript・wire・鍵が非互換。既存 fixture/ABI/ICP 実績を壊す |
| 既存 BN254 IPA に Pasta profile を追加する（同一 namespace 内で分岐） | 不採用 | magic/profile/API の誤用を型で防げない。既存 profile の意味が曖昧になる |
| `halo2-axiom` を Zakura の re-export で置き換える | 不採用 | 別実装であり、上流の型・transcript・PCS を同一視できない。upstream-first に反する |
| 独立 namespace で upstream-first adapter を実装する | **採用** | 既存方式を変えず、Pasta の値を独立に扱える。upstream の API に限定できる |
| upstream に VK/PK serialization が入るまで何も出さない | 一部採用 | key artifact は blocked のまま。Phase 1–2 の handle ベース API は先に提供する |
| `zakura` を `full` に含める | 不採用 | 既定 archive / wasm 配布物 / 既存方式の非回帰条件を変える |
| upstream を fork / vendored patch する | 不採用（現時点） | 4.0.0 の API で Phase 1–2 は足りる。必要な変更は upstream PR か承認済み patch として別途扱う |
| 鍵を Debug/bincode/メモリダンプで永続化する | 不採用 | 非 upstream の不安定表現を wire にしない。相互運用・監査ができない |

## Consequences

### Positive

- 既存 BN254 IPA / KZG / Groth16 / Bulletproofs / Plonky2/3 の API・ABI・
  wire・fixture・配布物を変更せずに、Pasta/Vesta の transparent IPA backend を
  追加できる。
- profile id・magic・marker type・archive が独立しているため、誤用が
  fail closed する。
- 組み込み回路は小さく、witness/instance schema と `k` 範囲が固定されて
  おり、codec の負例テストと pin の議論がしやすい。
- `verify-only` で prover/keygen を落とせるため、将来の ICP/wasm verifier に
  向けた足場がある。

### Negative

- 鍵 artifact がないため、cold start のたびに keygen が必要で、プロセス間で
  鍵を共有できない。cache eviction もプロセス内に閉じる。
- `vkDigest` は upstream の Debug 表現に依存する。upstream の更新で値が
  変わり得るため、永続的な鍵 identity として使えない。
- handle はプロセス内リソースであり、Web Worker / canister / 別プロセスへ
  そのまま渡せない。Browser/ICP adapter は別設計が必要。
- 組み込み回路は汎用 gadget／基盤であり、アプリ固有の ledger/Note protocol は
  含まない。外部回路は Rust の compile-time adapter で登録できるが、Nim/JS から
  の実行時登録やライブラリ内への Note semantics の埋め込みは行わない。
- external profile はプロセス内で最大 64 件の interned `&'static CircuitProfile`
  として保持する（`Box::leak`、bounded cache）。プロセス lifetime の小さな
  固定コストであり、鍵や witness は保持しない。
- upstream 3 crate の API/feature 変更に追随する必要がある。MSRV 1.97 は
  既存ツールチェーンより新しい可能性がある。

### Neutral / operational

- 承認済み VK を使うアプリは、独立に digest を固定し `verifyPinned` を使う
  必要がある。unpinned `verify` は低レベル関数である。
- `domain_tag` を含むアプリ固有の意味論は、アプリ側の回路で拘束する。

## Phase 3–6 の未実装項目と blocked 状態

本変更は Branch 105 の Phase 1–2（profile/codec/組み込み/gadget 回路/外部
circuit adapter/handle/C ABI/Nim API）、Phase 4 の Udon PoC、Phase 5 の
archive manifest / optional feature / verify-only / wasm archive / Node/WASM
smoke / isolation CI に相当する。以下は **未実装** であり、実装済みと主張
しない。

| Phase | 項目 | 状態 |
|---|---|---|
| 3 | 公開 params/VK/PK artifact、canonical key serialization、bounded VK/PK cache、prepared zero-check / orbits、Bento embed PoC、final-MSM instrumentation | **blocked**（upstream に VK/PK serialization がない）。upstream `orbits` feature の opt-in PoC、`prepare_zero_checks` arming/API、同等性テスト、Bento `Pod` layout PoC は実装したが、final-MSM instrumentation、prepared cache 再利用測定、reference differential、実際の URS/PK/VK artifact embedding は未実装 |
| 4 | Udon の FFT/MSM/field/curve 直接利用、Bento artifact、Sensei 比較、decoded PK/workspace cache、Browser ST/MT | Udon field/FFT/MSM PoC は KAT equality 539 checks で実装（proof engine 未統合、速度主張なし）。Bento `Pod` layout PoC は実装済み。Bento artifact/Sensei/decoded PK cache/Browser MT は未実装。Browser ST Worker は実装済み |
| 4 | Sinsemilla gadget/profile の評価 | native hash cost の PoC は実装（32-level chain、Sinsemilla vs Poseidon、`docs/engineering/zakura-sinsemilla-evaluation.md`）。同 statement の Sinsemilla circuit profile は未実装 |
| 5 | Udon/Bento adapter、Browser wasm-bindgen Worker（ST/MT）、ICP verify-only canister、bindings/release 統合、PocketIC 実測 | 未実装（C ABI/Nim、archive 分離、verify-only symbol closure、minimal isolation CI、wasm32 archive build/split/verify、Node/WASM wasm-bindgen smoke、single-thread Browser Worker smoke、C header/C smoke、release tarball contract、zakura 専用 release asset/fetch tool、consumer smoke は実装） |
| 6 | 同一条件の 4 軸ベンチマーク、cold/warm/upgrade・`k` 交互・不正 proof 予算、fuzz、独立 security review、採用判定 | 部分（deterministic codec property test、11 回路 native probe、in-process cold/warm/k/params-cache matrix は実装。4 軸比較・fresh-process cold/upgrade・実 browser/ICP 計測・security review は未実装） |

補足:

- Udon/Bento adapter は upstream の halo2-proofs が Udon を直接依存に持たない
  ため、単に Zakura Halo2 を導入しただけでは得られない。別 PoC が必要である。
- Browser Worker、ICP verify-only canister、4 軸ベンチマークはこの変更の
  成果物に含まれない。`verify-only` の archive symbol closure も CI で
  確認するまで未検証である。
- 本 ADR の「Accepted」は opt-in の experimental namespace としての採用で
  あり、production / mainnet / 実資産用途の承認ではない。

## Security notes

- **未監査。** upstream `zakura-halo2-proofs` / `zakura-halo2-gadgets` /
  `zakura-halo2-poseidon` と本 wrapper は、本プロジェクトの独立監査を
  受けていない。**実資産用途に使用しない。**
- **鍵の信頼。** handle はプロセス内で `prepare` が生成した VK を保持する。
  `verify` はその VK を信頼する低レベル関数である。承認済み artifact の
  同一性が必要な場合は、独立に固定した `vkDigest` と `verifyPinned` を使う。
  ただし現時点の `vkDigest` は upstream Debug 表現に依存するプロセス内 pin
  であり、canonical VK の hash ではない。永続 artifact の pin には使えない。
- **構造検証は認可ではない。** magic・profile id・circuit id・header binding
  の成功は、その VK がアプリの意図する回路であることを保証しない。
- **乱数。** prover は OS entropy（`SysRng`）から `StdRng` を seed する。
  固定 seed・時刻・JS `Math.random` への fallback はない。entropy 失敗は
  `RANDOM_FAILED` (19) で fail closed する。
- **zeroization。** Rust 側は witness のコピーを `zeroize` するが、Nim / JS /
  OS のコピー、GC、crash dump まで保証しない。Nim の `seq` は呼び出し側の
  責任で扱う。
- **side-channel。** upstream の field/curve/MSM/FFT は variable-time を
  含み得る。prover の witness/blinding に対する side-channel 耐性は保証しない。
- **domain tag。** value-conservation の `domain_tag` は canonical field と
  して decode されるが、現在の組み込みゲートでは拘束されない。アプリが
  in-circuit で束縛するまで認可・domain separation に使わない。
- **非互換。** BN254 IPA / KZG、Zcash Sapling / Orchard、Zcash node /
  wallet / consensus との互換はない。既存 proof・鍵・field を Zakura に
  流用しない。逆も同様である。
- **verify-only closure。** `zakura-verify-only` は upstream をコンパイル
  できるが、最終 archive / wasm の symbol closure を独立に監査した記録は
  ない。CI で prover/keygen 依存が残らないことを確認するまで、検証済みと
  主張しない。
- **性能・監査の非主張。** この変更にベンチマーク数値・監査結果・
  production gate の合格記録は含まれない。

## References

- Branch 105 ルール（Phase 0–6、元要件、参考資料）
- [docs/zakura.md](../zakura.md)（公開 API・wire・profile・検証手順）
- [ADR 0097](ADR-0097-per-algorithm-ffi-archives.md)（方式別 archive）
- [docs/halo2-ipa.md](../halo2-ipa.md)（既存 Halo2 IPA / BN254）
- [docs/release-artifacts.md](../release-artifacts.md)（archive 配布・pin）
- [docs/zkp-dependencies.md](../zkp-dependencies.md)（依存 license / target）
- upstream: `https://github.com/zakura-core/common`
  （`crates/halo2_proofs`、`crates/halo2_gadgets`、`crates/halo2_poseidon`）
