# ADR-0125: P2 ICP verify-only の代表経路（`0x2_0004`）と `0x2_0003` の後続分離

- Status: Accepted（#124 PR scope、experimental）
- Date: 2026-12-13
- Related: ADR-0105, ADR-0114, ADR-0118, `docs/engineering/pasta-prf-target-runtime.md`

## Context

P2（Pasta/Zakura）の external circuit は 2 種類ある。

- `0x2_0003`: `TwoPathU128PrfCircuit`（2-path Merkle32 + u128 conservation + PRF×2、k=14）
- `0x2_0004`: `PrfCircuit`（PRF 単体、k=8）

`0x2_0003` は native / C ABI / Nim / Node WASM / 実 Chromium Worker /
WASI verify-only で PASS している。一方、ICP verify-only canister の
`canister_init` は k=14 の VK keygen を必要とし、PocketIC の 25 分窓でも
完了しない。upstream `zakura-halo2-proofs` 4.0.0 には VK の canonical
serialization が無いため、prepared VK を canister 間で永続化・共有できない。

参考計測（native, 2026-12-13）:

- `Params::<VestaAffine>::new(14)`: 1.97 s、serialized 1,048,644 B
- verify-only `prepare_external::<TwoPathU128PrfCircuit>(14)`: 3.82 s
- `0x2_0004`（k=8）ICP: install 1.99 s、honest verify 269,483,869 instructions

したがって `0x2_0003` の ICP runtime は、VK serialization / 高速 VK 導出 /
実ネット相当の init 上限が揃うまで再現可能な blocker である。

## Decision

#124 の PR Ready における **P2 ICP verify-only の代表経路を `0x2_0004`
（PRF 単体、k=8）** とする。`0x2_0004` は honest / tampered / wrong public /
wrong VK / wrong circuit の ICP verify を PASS している。

`0x2_0003` composite の **ICP verify-only のみ**を後続 Issue に分離する。
`0x2_0003` の native / C ABI / Nim / Node / Worker / WASI は引き続き必須で
あり、既存 PASS を維持する。`0x2_0003` の ICP を PASS したとは表示しない。

## Consequences

- G2 は「P2 ICP は `0x2_0004` で代表、`0x2_0003` ICP は後続」という
  maintainer 承認済みスコープで判定できる。ただし PR 説明に明示する。
- `0x2_0003` の ICP 再開条件:
  1. VK の canonical serialization / prepared VK artifact
  2. init 予算内の高速 VK 導出
  3. 実ネット相当の instruction/time 上限での正式計測
- 0x2_0003 の他 target、0x2_0004 の全 target、BLS/P1 の既存 target は
  削減しない。
- 本 ADR は production / mainnet / Gate D の承認ではない。第三者 KAT、
  独立 cryptanalysis、外部監査、ceremony/key provenance は未了のまま。
