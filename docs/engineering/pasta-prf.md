# Pasta/Zakura field-native PRF（experimental）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


状態: **experimental 実装済み。** Pasta `Fp` 上の keyed sponge（secret
capacity）を、既存の upstream `P128Pow5T3` permutation で instantiate した。
native reference、in-circuit gadget、KAT、`MockProver` の正負例を実装・検証した。

- 日付: 2026-12-12
- 対象: `examples/zakura-external-circuit/src/prf.rs`
- テスト: `examples/zakura-external-circuit/tests/prf.rs`
- 関連: [H3 BLS PRF](h3-poseidon-prf.md) / [H0a Goldilocks/Pasta 評価](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h0a-goldilocks-pasta-evaluation.md)
- 上位方針: `.agent/rules/branch/124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後.mdc`
  の 2026-12-11 実装優先方針 / P2 / H3

## 1. スコープと非主張

実装済み:

- Pasta `Fp`、`P128Pow5T3`（width 3, rate 2, capacity 1, `R_F=8`, `R_P=56`,
  `x^5`）の **keyed sponge with secret capacity**。
- `prf_native` と独立 permutation 参照実装（`permute_native`）。
- `PrfCircuit`（`Pow5Chip` / `PoseidonSpongeInstructions::add_input` /
  `PoseidonInstructions::permute`）。
- native KAT 7 本、native/circuit 一致、wrong key/domain/context/output/
  instance の拒否、key policy の拒否。
- `k = 8`、`CircuitGates` metadata（custom constraint polynomials 11、gates 4）。

主張しないこと:

- **未監査**。第三者 KAT なし。外部 cryptanalysis なし。
- 単一 `Fp` 出力の generic bound は約 `2^-127.5` であり、**strict 128-bit
  ではない**。multi-element digest への切り詰めもしない。
- keyed sponge の PRF 仮定は、Merkle hash の collision/preimage 監査で
  カバーされない。ADR-0117 C / ADR-0119 の BLS 実装と同じ仮定クラスであり、
  本 Pasta 実装は独自方式ではなく公表モードの instantiation である。
- production / 実資産利用は不可。Gate D（第三者監査・独立暗号レビュー・
  key provenance・release 承認）は未了。
- 性能 p50/p95、WASM/ICP、mobile 実機は **NOT MEASURED**。

## 2. Exact construction

```text
field      : Pasta Fp
permutation: P128Pow5T3 (width=3, rate=2, capacity=state[2],
             R_F=8, R_P=56, alpha=5, upstream round constants/MDS)
CAPACITY_TAG = Fp(le32("RCG-PASTA-PRF-CAP/v1") || 0...)

prf(key, domain, context):
    state = [0, 0, key + CAPACITY_TAG]
    state[0] += domain          // add_input, rate lane 0
    state[1] += context         // add_input, rate lane 1
    state = P128Pow5T3::permute(state)
    return state[0]             // single Fp
```

- capacity lane は upstream `halo2_gadgets` の layout に合わせて `state[RATE]`
  （index 2）。rate lane は index 0/1。
- メッセージはちょうど rate 1 block（`domain`, `context`）で、padding は不要。
- `CAPACITY_TAG` は ASCII 20 byte を little-endian 整数として 32 byte に
  zero-pad し、`Fp::from_raw` で reduced した固定値。20 byte なので modulus
  未満で canonical。テスト
  `capacity_tag_matches_ascii_derivation` が同じ導出を再計算する。
- permutation は upstream の constants を使う独立実装。crate 内 private の
  `permute` を呼ばず、full/partial round の構造を直接転記している。round 数・
  定数・MDS の変更はない。

## 3. Key / domain policy

`validate_key(key)` は次を拒否する。

| 条件 | 理由 |
|---|---|
| `key == 0` | capacity が公開 tag と一致する |
| `key + CAPACITY_TAG == 0` | capacity が 0 になり公開される |
| `key + CAPACITY_TAG == ConstantLength::<2>::initial_capacity_element()` | upstream Merkle domain と衝突する |

- 高レベル API は `prf_native_checked` / `validate_key` を使う。
- 回路は canonical `Fp` なら任意の key を受理する（数学的には有効でも
  policy 違反の key を in-circuit で拒否しない）。`key` は capacity lane に
  in-circuit で拘束されるため、key を無視した witness は通らない。
- key は CSPRNG で生成し、少なくとも 128-bit entropy を要求する。
- `domain` は用途分離用の固定 public 定数または witness。本回路では
  advice に allocate して拘束し、host-only にはしない。
- `context` も拘束された advice。output は `expected` と instance に
  `constrain_equal` する。

## 4. Native KAT（self-generated regression vectors）

以下は `prf_native` の出力を canonical big-endian 32 byte hex で固定した
**自己生成の回帰 vector** であり、第三者 KAT ではない。入力は
`(key, domain, context)`。

| # | 入力 | 出力 |
|---|---|---|
| 1 | `(0, 0, 0)` | `07bcdd4fe3336c6475454413bc89ffc9fdd4151d07bb35ed204b15196d41a678` |
| 2 | `(1, 0, 0)` | `1c2451e564244a6cc1f8af8a1c590ca6fbc91dc2095552dac3e537d6c4c6ec52` |
| 3 | `(p-1, 7, 9)` | `0857f34bf5467b3b2b14b5a5143d38709e9f377f3b8a11d60704fa262c13af82` |
| 4 | `(KEY_A, DOMAIN_A, CONTEXT_A)` | `19b72220ca6742c2e30534d7b23d198f8b1d8e4e68ed7bec574b59ee96d4bbf5` |
| 5 | `(KEY_A, DOMAIN_B, CONTEXT_A)` | `2bc8eb7afe1d0f157e1ded8c0f66db4d4472ffb1b28c02e779377c9ef9602cd6` |
| 6 | `(KEY_A, DOMAIN_A, CONTEXT_B)` | `06966f4d90e71001023bc9ce5977e0c95a59ee75f6e9c637e614532dee85110f` |
| 7 | `(p-2, DOMAIN_B, CONTEXT_B)` | `04fc9790605f57372821fe8348b44ec97abeeaf080436f1a5d4e898efd1dec79` |

`KEY_A` 等の固定値は `tests/prf.rs` の `Fp::from_raw` 定数。case 5/6 は
domain のみ / context のみを変え、出力が変化することを固定している。
再生成は次で行う。

```sh
cd examples/zakura-external-circuit
cargo test --locked --test prf -- --ignored --nocapture dump_native_kat
```

## 5. Circuit と MockProver

`PrfConfig` は `Pow5Chip::configure::<P128Pow5T3>` と次だけを持つ。

- Poseidon state 3 advice + `partial_sbox` + `rc_a[3]` / `rc_b[3]`、
- `key` / `capacity` / `domain` / `context` / `expected` advice、
- 1 instance column（public output 1 個）、
- `capacity = key + CAPACITY_TAG` を強制する selector gate。

`PrfCircuit::synthesize` は rate 0/1 を `assign_advice_from_constant` で 0 に
固定し、capacity を key から witness 計算したうえで gate で拘束する。
`Absorbing::init_empty` に `PaddedWord::Message(domain)` /
`PaddedWord::Message(context)` を入れ、`add_input` → `permute` → `state[0]` を
`expected` と `constrain_equal`、`expected` を instance に束縛する。

検証結果（`cargo test --locked --test prf`）:

- native KAT 7/7 一致、
- native と circuit の一致（7 cases、`MockProver::verify() == Ok(())`）、
- wrong key / domain / context / expected / public instance は `verify().is_err()`、
- key policy の zero / `-CAPACITY_TAG` / Merkle capacity collision を拒否。

constraint metadata（`halo2_proofs::dev::CircuitGates`）:

```text
PrfCircuit: k=8 custom_constraints=11 gates=4
```

`custom_constraints` は `CircuitGates` が列挙する custom constraint polynomial
数であり、Poseidon の round row 展開後の総 row 数ではない。64 rounds は
1 permutation あたり約 65 advice row を使う。

## 6. 残課題

- 第三者 KAT、独立 cryptanalysis、外部監査（Gate D）。
- strict 128-bit を主張しないための typed digest / multi-element output の
  要否判断（本実装は単一 `Fp`）。
- Pasta 側の PRF を `RCCIRB2`/Zakura wire に載せる統合、cross-runtime
  （WASM/ICP）と性能測定は本担当外。**NOT MEASURED**。
- key 生成・保管・zeroization の運用契約は consumer 責任。本 example は
  CSPRNG 生成と policy 検査の helper のみを提供する。

## 7. PRF 単体 circuit と cross-runtime（S09a/S09b 追補）

S09a は composite `0x2_0003` とは別に、PRF 単体 `PrfCircuit` を
`ApprovedCircuit` `0x2_0004` / version 1 / k=8 として登録した。本節は追補で
あり、上の exact construction・KAT・非主張を置き換えない。

| 項目 | 値 |
|---|---|
| circuit id / version / k | `0x2_0004` / 1 / 8 |
| witness | 96 B（key / domain / context の canonical big-endian `Fp`） |
| public | 1 値（envelope 68 B） |
| proof | 2,848 B |
| circuit digest | `[0x9f; 32]`（composite `[0x9e; 32]` と独立） |

- fixture expected は independent native reference `prf_native` から生成し、
  circuit 出力をコピーしていない。native real keygen/setup/prove/verify と
  key/domain/context/output mutation、wrong descriptor/VK/proof、
  非canonical input を拒否する（[prf-unit-real-proof](prf-unit-real-proof.md)）。
- S09b の runtime: C ABI / Nim / Node WASM / 実 Chromium Worker / ICP（k=8）
  は **PASS**。Node/Worker は cross-verify し、`witnessZeroized=true`。
  ICP `0x2_0004` は honest 269,656,338 instructions。
- composite `0x2_0003` の runtime は native / C ABI / Nim / Node / Worker /
  WASI が PASS だが、ICP は k=14 keygen が PocketIC 窓内で完了せず
  **BLOCKED**（[pasta-prf-target-runtime](pasta-prf-target-runtime.md) §7）。
- `0x2_0004` の WASI は S10 追補で PASS（honest/pinned/wrong VK/tampered/
  wrong public）。Browser threads は **NOT SUPPORTED**。mobile / mainnet は
  **NOT MEASURED**。
- KAT は self-generated regression または同一 repo 内の独立実装であり、
  第三者 KAT・独立 cryptanalysis・外部監査は **NOT FOUND / Gate D** の
  ままである。
