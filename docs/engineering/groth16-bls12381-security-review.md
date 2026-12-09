# Groth16 / BLS12-381 security review checklist（未実施）

状態: **NOT PERFORMED / BLOCKED**

このファイルは、experimental な Groth16/BLS12-381 profile に対する
**これから行うべきレビューの checklist** であり、レビュー結果ではない。
本ブランチでは独立レビュー・第三者監査・実回路監査を実施していない。
チェック済みと表示された項目、finding、承認は存在しない。

対象 commit / branch:

- Branch 119 `119-security-設計実装-groth16bn254-の廃止と-bls12-381-互換-profilefri-移行設計`
- 対象 code: `rustcrypto-ffi/src/groth16_bls12381.rs`、
  `groth16_bls12381_prover.rs`、`groth16_circuit.rs`
- 対象 ABI: `docs/groth16-bls12381.h`
- Cargo feature: `groth16-bls12381` / `groth16-bls12381-prover`
- archive: `groth16_bls12381` / `groth16_bls12381_prover`

> 監査 report を書くときは、reviewer、commit、対象機能、scope、finding、
> remediation、未解決事項を記録する。外部監査がない状態を、実装者が
> 「内部レビュー済み」として自己承認しない。

## 1. Scope checklist

- [ ] codec / 外部入力の parse 順序（cap → header → length → canonical → digest → verify）
- [ ] proof / VK / PK の magic、version、profile、body length、trailing bytes
- [ ] G1 / G2 の checked compressed decode、on-curve、subgroup
- [ ] infinity の扱い（proof は許容、VK は拒否、PK query は upstream semantics）
- [ ] `Fr` の canonical 32-byte BE と non-canonical rejection（silent reduce なし）
- [ ] public input count と `ic_count` / `gamma_abc_g1` の一致
- [ ] `circuit_digest` / `vk_digest` の framing、domain、順序、長さ
- [ ] caller-supplied VK の独立取得・pin。proof 同梱情報を trust anchor にしない
- [ ] VK / PK / proof の cross-profile / cross-curve reject
- [ ] circuit IR `RCCIRB1` の slot 順、前方参照、op 引数、constant、cost
- [ ] range / select / boundedSum の制約健全性（field wraparound、carry）
- [ ] Poseidon / Merkle / PRF の明示的 `UNSUPPORTED_PROFILE`（silent fallback なし）
- [ ] prover の RNG callback（OS / Web Crypto、失敗時 fail closed）
- [ ] witness の zeroization 範囲と限界
- [ ] panic が C ABI の外へ出ないこと
- [ ] status code の既存番号再利用と ABI 互換
- [ ] verify-only archive に `_prove` / `_setup` が含まれないこと（symbol closure）
- [ ] default `full` / 標準 bundle に BLS archive が含まれないこと
- [ ] legacy BN254 との非相互運用、暗黙移行がないこと

## 2. Negative / adversarial checklist

- [ ] 改ざん proof（A / B / C の各点、header、digest、body length）
- [ ] 改ざん VK（各点、circuit digest、ic_count、trailing bytes）
- [ ] wrong VK / wrong circuit / wrong profile / wrong codec version
- [ ] `ic_count = 0`、`ic_count > 4096`、public inputs `> 4095`
- [ ] non-canonical `Fr`（modulus 以上、leading zero 以外の表現）
- [ ] identity / infinity 点の不正配置
- [ ] null pointer + nonzero length、zero-length contract、NULL output
- [ ] length overflow、oversize circuit / key、resource limit
- [ ] forward reference、未知 tag、引数数不一致、非 canonical 定数
- [ ] valid encoding だが成立しない proof（status 8）
- [ ] malformed と verification failure の区別
- [ ] prover の invalid witness、circuit / PK mismatch
- [ ] RNG callback 不在・失敗・部分充填
- [ ] cross-profile: BN254 proof を BLS verifier に、BLS proof を BN254 verifier に
- [ ] `bls.nim` の BLS signature / 公開鍵を Groth16 wire として渡す
- [ ] fuzz（codec、circuit IR、PK loader）
- [ ] 実回路の制約カバレッジ（cubic、range u128、Merkle32、2-in/2-out）

## 3. Cryptographic review checklist

- [ ] BLS12-381 の parameter と security estimate の出典・適用範囲
- [ ] Groth16 の trusted setup 前提と、single-party setup の限界
- [ ] `ark-groth16` / `ark-bls12-381` 0.5 の API 使用が upstream semantics に一致
- [ ] transcript / challenge の生成が upstream と同一で、独自改変がない
- [ ] public input binding が回路と verifier の両方で一致
- [ ] circuit digest が field / gadget revision / profile を束縛
- [ ] range / select / boundedSum の soundness（adversarial witness）
- [ ] hash gadget 非対応が明示 error であり、別回路への silent 置換がない
- [ ] side-channel（variable-time field / curve / MSM）の評価
- [ ] 乱数品質、seed の取り扱い、固定 seed の test 隔離
- [ ] witness / secret の log / fixture / provenance への漏えいがない
- [ ] BN254 Poseidon parameter の再利用がない
- [ ] PQ 非対応の明示

## 4. Packaging / supply-chain checklist

- [ ] `Cargo.lock` の version / checksum / license
- [ ] advisory / RUSTSEC / `cargo audit`
- [ ] SBOM と上流 commit / release の対応
- [ ] `archives.json` の root / forbidden prefix / system link flag
- [ ] `build_archives.py` の symbol ownership と link order
- [ ] verify-only archive の symbol closure（`nm` / `llvm-nm`）
- [ ] default bundle からの除外（manifest の `algorithms`）
- [ ] Nim manifest resolver 経由のリンク（手動 `--passL` なし）
- [ ] fresh consumer の build / link / run
- [ ] wasm32-unknown-unknown / wasm32-wasip1 / macOS arm64 の build
- [ ] release tarball の checksum と再現性

## 5. Gate status

| Gate | 内容 | 状態 | 必要な evidence |
|---|---|---|---|
| A | design / legacy isolation | 実装済み（文書化） | 既定 bundle に BLS が含まれない CI 証跡、legacy banner、ADR |
| B | profile / consumer / negative tests | 一部 | cross-profile、fuzz、fresh consumer、malformed の実行結果 |
| C | real target performance | **NOT MEASURED** | native / wasm / browser / ICP の p50/p95、size、memory |
| D | independent security review / release approval | **BLOCKED** | reviewer、commit、scope、finding、remediation、承認 |

A–C を満たしても D が未完なら experimental / staging のみ。D の完了を
実装エージェントが自己承認してはならない。

## 6. Known blockers

- 独立暗号レビューが未実施。
- 第三者監査が未実施。upstream arkworks の監査も本 wrapper / circuit / codec に
  流用できない。
- `cargo audit` / RUSTSEC / SBOM が未測定。
- BLS profile 固有の CI / archive isolation gate が未配線。
- 本番 ceremony / 承認済み鍵 provenance が存在しない。
- native / wasm / browser / ICP の性能が未測定。
- 実回路の constraint-level adversarial test が未完了。

## 7. Sign-off template（未記入）

```text
Reviewer:
Affiliation:
Date:
Target commit:
Scope (files / features / archives):
Upstream versions / checksums:
Findings (id, severity, description, remediation, status):
Residual risks:
Approved for: experimental / staging / production (circle one)
Signature / URL:
```

現時点では未記入であり、production approval は存在しない。

## 関連

- [ADR-0110](../adr/ADR-0110-groth16-bls12381.md)
- [verifier API / wire](../groth16-bls12381.md)
- [prover / circuit IR](../groth16-bls12381-prover.md)
- [dependency / ABI / fixture inventory](groth16-bls12381-inventory.md)
- [C header](../groth16-bls12381.h)
