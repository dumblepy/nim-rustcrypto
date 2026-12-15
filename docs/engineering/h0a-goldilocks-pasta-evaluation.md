# H0a: Goldilocks / Plonky3（P1）と Pasta / Zakura（P2）の hash-bearing statement 評価

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


- 日付: 2026-12-10
- HEAD: `c7b4eacb7863af074a70ae7d341c65ce70bfbacd`
- Branch: `124-security-設計実装-groth16-bls12-381-の-poseidonmerkle32prf-gadget-移植123-完了後`
- 位置づけ: **評価であり、採用決定・production 承認・独立監査ではない。** 本評価は
  [ADR-0114](../adr/ADR-0114-migration-priority.md) の P1 → P2 → P3 順序を前提に、
  同一 statement に対する現状の表現力をコードとテストで確認したものである。
- 作業ツリーには branch rule の未コミット変更がある。ADR-0114 は HEAD
  `c7b4eac` に含まれる。本評価は HEAD の source を対象とし、branch rule の
  差分には依存しない。

## 1. 評価対象 statement

1. 独立な Merkle32 membership 2 本（depth ちょうど 32、leaf→root、boolean direction、共有 public root）
2. secret witness
3. u128 amount range
4. 2-in/2-out value conservation
5. PRF（承認済み construction がある場合のみ。本リポジトリには無いため **unsupported** 扱い）
6. public root / digest / amount binding
7. native と circuit / AIR の equality、native / wasm target

「同じ statement」を 1 つの proof で扱えるかを主眼にする。個別 gadget の存在だけでは
composite の成立を意味しない。

## 2. Capability matrix

| capability | Goldilocks / Plonky3 | Pasta / Zakura | evidence（file / test） | gap |
|---|---|---|---|---|
| Merkle32 depth 32、2 paths、共有 root | **可**。external example は 2 lane + shared root | **一部**。built-in は single path のみ | Goldilocks: [`merkle_pair.rs`](../../examples/plonky3-external-air/src/merkle_pair.rs)、[`lib.rs`](../../examples/plonky3-external-air/src/lib.rs) の `MERKLE_DEPTH = 32`、[`spend.rs`](../../examples/plonky3-external-air/src/spend.rs)。Pasta: [`circuits.rs`](../../rustcrypto-ffi/src/zakura/circuits.rs) の `MerkleMembershipCircuit`、[`profile.rs`](../../rustcrypto-ffi/src/zakura/profile.rs) の `MERKLE_MEMBERSHIP_PROFILE` | Pasta に 2-path / shared-root の built-in が無い |
| boolean direction（level 0 = leaf 隣接） | **可**。`assert_bool(direction)` + level 順を schedule で固定 | **可**。gate に `bit*(1-bit)`、decode が 0/1 以外を拒否 | Goldilocks: [`application_merkle.rs`](../../rustcrypto-ffi/src/plonky3/application_merkle.rs)、`spend::tests::direction_byte_two_is_rejected_by_witness_and_trace_boolean`。Pasta: `decode_merkle`（0/1 以外は `InvalidWitness`）、`merkle_membership_roundtrip`、`arbitrary_merkle_rejects_wrong_root_depth_and_direction` | なし（両者とも direction を制約） |
| secret witness | **可**。`ProverAir` の witness bytes と public を分離 | **可**。`Value<Fp>` の private witness と instance を分離 | Goldilocks: `application.rs` の `ProverAir::decode_witness`、`spend::fixture`。Pasta: [`registry.rs`](../../rustcrypto-ffi/src/zakura/registry.rs) の `prove` | なし |
| u128 amount range | **一部**。u128 helper と `Deposit` は full-width。`Spend/SpendV2` は u64 | **一部**。`RangeU128Circuit` は standalone。composite 無し | Goldilocks: [`application_uint.rs`](../../rustcrypto-ffi/src/plonky3/application_uint.rs) の 16-bit limb、[`deposit.rs`](../../examples/plonky3-external-air/src/deposit.rs) の `ValueEncoding::U128`、`deposit::tests::deposit_proves_full_width_amount_and_binds_every_public_limb`。Pasta: `RangeU128Circuit`、`range_u128_roundtrip` | **Spend 系は 4 limbs = u64**。u128 と 2-path が同一 AIR に無い |
| 2-in/2-out value conservation | **一部**。u64 checked add の 2-in/2-out は有る | **一部**。u64 の 2-in/2-out は有る | Goldilocks: `spend::tests::independent_paths_and_amount_conservation`、`amount_overflow_and_underflow_are_rejected`。Pasta: `ValueConservationCircuit`、`value_conservation_roundtrip` | **両者とも u128 conservation ではない** |
| PRF | **unsupported**。承認済み construction が無い | **unsupported**。`nullifier` は hash であり PRF 承認ではない | Goldilocks: `src/plonky3/` に PRF API/opcode 無し。Pasta: `native_nullifier` / `NullifierCircuit` は `Poseidon_{ConstantLength<3>}` | **PRF は両者とも未承認・未実装**（H3 gate） |
| public root / digest / amount binding | **可（個別 AIR 内）** | **可（個別 circuit 内）** | Goldilocks: Spend の root/tags/outputs/fee、Deposit の amount/commitment/receipt。Pasta: Merkle root、range amount、value conservation の total/domain tag | 全 capability を 1 statement で同時に bind する composite が無い |
| native / circuit（AIR）equality | **一部**。sponge/permutation は native と一致。composite は fixture の native root を AIR で検証 | **一部**。native root を circuit の public に束縛。trace 直接比較ではない | Goldilocks: `application_hash::tests::native_hash_matches_explicit_upstream_pad10_sponge`、`canonical_vectors_match_native_bytes_and_air`、`poseidon2_constraints::tests::air_trace_matches_upstream_for_boundary_and_random_states`。Pasta: `merkle_membership_roundtrip`（native `merkle_root` で root を作り prove/verify） | 対象 composite 単体の native/AIR equality は未測定 |
| WASM / browser | **実装済み・本次評価では未実行**。external wasm と実 Chromium CI がある | **一部**。wasm archive、Node smoke、single-thread Browser Worker がある | [`ci/test_plonky3_application_web.sh`](../../ci/test_plonky3_application_web.sh)、[`ci/test_zakura_browser.sh`](../../ci/test_zakura_browser.sh)、[`docs/zakura.md`](../zakura.md) | Pasta は MT/threads/COOP-COEP/ICP 未実装。本次評価で wasm は再実行していない |
| proof system / interop | Hiding FRI STARK（Goldilocks） | Halo2 IPA（Vesta / Pasta、Blake2b transcript） | [`docs/plonky3.md`](../plonky3.md)、[`docs/zakura.md`](../zakura.md) | **どちらも Groth16 proof/VK 相互運用なし**。Groth16 が要件なら pairing 必須 |

## 3. コードから確認した明示的 gap

1. **Goldilocks の Spend 系 amount は u64。** `spend.rs` / `spend_v2.rs` は
   `AMOUNT_LIMBS = 4`、`RANGE_WIDTH = 64`、witness の amount は 8 bytes。
   `ValueEncoding::U64` であり、u128 ではない。`deposit.rs` の 8 limbs / 16 bytes と
   混同してはならない。u128 の range と full-width binding は Deposit と
   `application_uint` にはあるが、2-path Spend には無い。
2. **Goldilocks の 2-in/2-out は u64 checked add。** `spend.rs` の 3 本の
   `assert_checked_add` は 4 limbs を扱う。u128 の 2-in/2-out は external example にも
   legacy composite（Merkle2 + u128 gadget）にも無い。legacy composite は
   `x + b` の u128 gadget を lane0 leaf に束縛するだけで、4 値の conservation ではない。
3. **Merkle depth の所在が異なる。** example は `MERKLE_DEPTH = 32` 固定だが、
   library core の `MerkleSchedule<const DEPTH: usize>` は depth パラメータ化されており、
   depth 0 を compile-time で拒否する。consumer が固定 32 を要求するなら example 側の
   契約を採用する必要がある。
4. **Pasta は fixed circuit profile + registry。** built-in は 11 circuit の固定 witness
   layout で、`RangeU128`、`ValueConservation`、`MerkleMembership` は別 circuit。
   `ApprovedCircuit` は compile-time の `Circuit<Fp>` であり、任意 AIR の実行時登録や
   byte からの回路ロードは無い。2-path / shared-root / u128 conservation を 1 つに
   まとめた built-in は存在しない。
5. **PRF は両 profile とも unsupported。** Goldilocks に PRF の関数・opcode は無い。
   Pasta の `nullifier` は domain-separated Poseidon hash であり、独立に承認された
   keyed PRF construction ではない。`docs/engineering/groth16-to-plonky3-migration.md`
   も `prf` を現 profile で未定義としている。
6. **Groth16 / R1CS interop はどちらも提供しない。** Goldilocks は FRI、Pasta は IPA。
   Groth16 の proof/VK をそのまま検証する要件がある場合、pairing を持つ BLS12-381
   fallback（P3）が別要件になる。BLS の hash gadget（HP-5）自体は依然 unsupported で
   あり、この interop 要件とは独立である。
7. **Pasta の VK/PK は upstream 都合で in-process handle。** `zakura-halo2-proofs` 4.0.0
   に公開 VK/PK serialization が無いため、`registry.rs` は bounded handle と digest pin
   を使う。cross-process の鍵配布を前提にする consumer には追加設計が必要。
8. **両者とも未監査。** digest は Goldilocks 4×64-bit、Pasta 約 255-bit で、generic
   collision bound は約 127–127.5-bit。128-bit を自動的に主張しない。本評価は
   production 承認ではない。
9. **性能は NOT MEASURED。** 本次評価で benchmark は実行していない。下表の test
   実行時間は build/CI の実測であり、prove/verify の性能値ではない。

## 4. 判断と順序

- **P1 Goldilocks / Plonky3 を第一候補とする。** proof system を変更できる consumer に
  とって、2-path Merkle32 + shared root + boolean direction + secret witness +
  public binding + WASM の実装が既に揃っており、u128 range と hash/uint helper も
  library 側にある。不足は「u128 2-in/2-out を 2-path と同一 AIR で束縛する composite」
  と PRF である。
- **P2 Pasta / Zakura を第二候補とする。** fixed profile の Merkle32 single path、
  u128 range、u64 2-in-2-out conservation は個別に動く。採用には 2-path shared-root と
  u128 conservation を compile-time external circuit として新規に構成し、profile /
  witness layout / VK pin を固定する作業が必要。
- **P3 BLS12-381 は、Groth16 proof/VK/pairing interop や他候補で満たせない明示要件が
  ある場合に限る。** 「Goldilocks/Pasta に未実装があるから BLS」ではない。HP-5 hash
  gadget は未承認・未実装のままであり、BLS を選んでも hash-bearing statement が
  直ちに成立するわけではない。
- 本評価は **Goldilocks/Pasta の production 採用を承認しない**。採用には H0b/H0c、
  profile 承認、独立監査、性能・target 実測が必要。

## 5. What remains

- [ ] Goldilocks に「Merkle32 × 2 + u128 amount range + u128 2-in/2-out + public
      root/digest/amount binding」を 1 AIR で束縛する composite を追加し、negative test
      と native/AIR equality を取る。u64 のままにする場合は consumer 契約として明記する。
- [ ] Pasta に 2-path shared-root Merkle と u128 conservation の compile-time circuit を
      追加するか、Pasta を single-path / u64 用途に限定する。
- [ ] PRF は H3 の独立採用 gate まで **unsupported** のまま。hash や nullifier を
      PRF と表示しない。
- [ ] Groth16 proof/VK interop が要件かを consumer ごとに確定する。必要なら P3 の
      pairing / BLS 要件として別評価する。
- [ ] 独立監査、parameter provenance、KAT、128-bit security の評価。
- [ ] 性能（setup / prove / verify、proof size、WASM memory、IC instructions）は
      **NOT MEASURED**。今回の test 時間を性能根拠にしない。
- [ ] wasm / browser / WASI / ICP の対象別再実行（本次評価では未実行）。

## 6. 再現コマンドと結果

実行環境: Linux x86_64、debug profile（`--release` なし）。すべて HEAD
`c7b4eacb7863af074a70ae7d341c65ce70bfbacd`。

```sh
cd /application/examples/plonky3-external-air
cargo test --locked spend --lib
cargo test --locked deposit --lib
cargo test --locked merkle --lib

cd /application/rustcrypto-ffi
cargo test --locked --no-default-features --features plonky3 --lib plonky3
cargo test --locked --no-default-features --features zakura --lib zakura
```

| command | result | 内訳（実行された代表 test） |
|---|---|---|
| `cargo test --locked spend --lib` | **PASS** 20 passed / 0 failed / 20 filtered out（163.43s） | `spend::tests::independent_paths_and_amount_conservation`、`spend::tests::altered_paths_with_recomputed_hashes_fail_at_each_level`、`spend::tests::direction_byte_two_is_rejected_by_witness_and_trace_boolean`、`spend::tests::amount_overflow_and_underflow_are_rejected`、`spend_v2::tests::range_rows_bind_each_amount_limb_to_its_range_bits`、`spend_v2::tests::every_merkle_level_mutation_with_recomputed_hashes_is_rejected` |
| `cargo test --locked deposit --lib` | **PASS** 11 passed / 0 failed / 29 filtered out（157.43s） | `deposit::tests::deposit_proves_full_width_amount_and_binds_every_public_limb`、`deposit::tests::zero_amount_rejected_after_recomputing_hashes`、`deposit_v2::tests::honest_fixture_proves_and_every_public_field_is_bound`、`ffi::tests::deposit_fixture_round_trips_through_the_c_abi` |
| `cargo test --locked merkle --lib` | **PASS** 5 passed / 0 failed / 35 filtered out（10.80s） | `spend::tests::merkle_early_terminal_and_shortened_step_violate_fixed_depth`、`spend::tests::merkle_unused_lane_selector_and_zero_cells_are_constrained`、`spend_v2::tests::every_merkle_level_mutation_with_recomputed_hashes_is_rejected`、`ffi::tests::sponge_and_merkle_exports_are_canonical_and_length_checked` |
| `cargo test --locked --no-default-features --features plonky3 --lib plonky3` | **PASS** 45 passed / 0 failed / 25 filtered out（81.43s） | `application_hash::tests::native_hash_matches_explicit_upstream_pad10_sponge`、`application_hash::tests::canonical_vectors_match_native_bytes_and_air`、`application_merkle::tests::schedule_requires_a_terminal_row_and_valid_steps`、`application_uint::tests::native_limb_arithmetic_agrees_with_checked_u128` |
| `cargo test --locked --no-default-features --features zakura --lib zakura` | **PASS** 49 passed / 0 failed / 25 filtered out（29.15s） | `zakura::registry::tests::merkle_membership_roundtrip`、`zakura::registry::tests::range_u128_roundtrip`、`zakura::registry::tests::value_conservation_roundtrip`、`zakura::gadget_circuits::tests::arbitrary_merkle_rejects_wrong_root_depth_and_direction`、`zakura::gadget_circuits::tests::note_commitment_rejects_wrong_amount`、`zakura::gadget_circuits::tests::nullifier_accepts_honest_witness` |

注意:

- `--lib <filter>` は substring filter である。`spend` は `spend_v2` も、
  `deposit` は `deposit_v2` も実行する。
- 上記は test の PASS であり、composite statement 全体の成立や production 品質の
  証明ではない。
- 今回の実行では wasm / browser / WASI / ICP / benchmark は **未実行**。

## 7. References

- [ADR-0114: ZKP 移行の優先順位](../adr/ADR-0114-migration-priority.md)
- [docs/hash-profiles.md（HP-3 Pasta / HP-4 Goldilocks）](../hash-profiles.md)
- [docs/plonky3.md](../plonky3.md)
- [docs/zakura.md](../zakura.md)
- [docs/engineering/groth16-to-plonky3-migration.md](./groth16-to-plonky3-migration.md)
- [examples/plonky3-external-air/src/spend.rs](../../examples/plonky3-external-air/src/spend.rs)
- [examples/plonky3-external-air/src/spend_v2.rs](../../examples/plonky3-external-air/src/spend_v2.rs)
- [examples/plonky3-external-air/src/deposit.rs](../../examples/plonky3-external-air/src/deposit.rs)
- [examples/plonky3-external-air/src/merkle_pair.rs](../../examples/plonky3-external-air/src/merkle_pair.rs)
- [rustcrypto-ffi/src/plonky3/application_merkle.rs](../../rustcrypto-ffi/src/plonky3/application_merkle.rs)
- [rustcrypto-ffi/src/plonky3/application_hash.rs](../../rustcrypto-ffi/src/plonky3/application_hash.rs)
- [rustcrypto-ffi/src/plonky3/application_uint.rs](../../rustcrypto-ffi/src/plonky3/application_uint.rs)
- [rustcrypto-ffi/src/zakura/circuits.rs](../../rustcrypto-ffi/src/zakura/circuits.rs)
- [rustcrypto-ffi/src/zakura/profile.rs](../../rustcrypto-ffi/src/zakura/profile.rs)
- [rustcrypto-ffi/src/zakura/registry.rs](../../rustcrypto-ffi/src/zakura/registry.rs)
- [rustcrypto-ffi/src/zakura/external.rs](../../rustcrypto-ffi/src/zakura/external.rs)
