# ADR 0120 — Groth16 / BLS12-381 の Rust-only prepared proving-key cache

状態: **Accepted / implemented（experimental）。production / 実資産利用 / 独立監査 / ceremony は未承認（Gate D 未了）**

日付: 2026-12-12

関連:

- Branch 124 ルール（2026-12-11 V2-CUTOVER / H5 / §8）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)（v2 一本化。prepared-key の C ABI/handle を削除）
- [ADR 0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)（H3 PRF。PRF/T10 の制約数）
- [H5 v2 benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)
- [H3 PRF benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md)
- [Groth16 optimization evidence](../engineering/groth16-optimization.md)（実測の正規記録）
- [docs/groth16-bls12381-prover.md](../groth16-bls12381-prover.md)

## Context

ADR 0118 は v2 一本化のため、revision 1 の prepared-key API（`key_prepare` /
`key_release` / `prove_prepared`、Nim の `prepare` / `release`）と C ABI 上の
opaque handle を削除した。v2 の `prove` は呼び出しごとに `RCG16B2K` envelope を
checked decode（point decompression + subgroup 検査 + VK 再 encode/parse）する。

H5/H3 の native 実測では、この decode が `prove` 時間の大きな割合を占める。
T10（21,212 constraints、PK 6,203,284 B）では `prove` p50 が約 19.4 s（serial）で
あり、同じ envelope の parse だけで約 16.2 s かかる。decode は statement ごとに
不要で、同じ PK を複数 proof で使う用途では支配的な固定費になる。

一方、制約数・回路・wire を変えずに改善できる余地が次に残っている。

- 解析済み PK の再利用（decode の除去）。
- arkworks の parallel MSM/FFT（native のみ）。
- `Assigned::generate_constraints` の allocation（意味を変えない範囲）。

本 ADR はこのうち **Rust-only の prepared PK cache** の契約を確定し、並行して
実装した parallel feature と synthesis allocation 最適化の非semantic性・実測を
記録する。ADR 0118 の「C ABI/Nim から prepared handle を削除する」決定は維持し、
本 ADR は削除済み v1 ABI の復活ではない。

## Decision

### 1. Rust-only の `PreparedProvingKey`

`rustcrypto-ffi/src/groth16_bls12381_prover.rs` に次を追加する。

```rust
pub struct PreparedProvingKey {
    circuit_digest: [u8; 32],
    pk_digest: [u8; 32],
    proving_key: ProvingKey<Bls12_381>,
}

pub fn prepare(circuit: &Circuit, key: &[u8]) -> Result<PreparedProvingKey>;
pub fn prove_prepared<R: RngCore + CryptoRng>(
    circuit: &Circuit,
    prepared: &PreparedProvingKey,
    public: &[u8],
    witness: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>>;

impl PreparedProvingKey {
    pub fn prepared_circuit_digest(&self) -> [u8; 32];
    pub fn prepared_pk_digest(&self) -> [u8; 32];
}
```

- `prepare` は `prove` と同じ `load_key` を 1 回だけ実行する。すなわち
  `RCG16B2K` magic / codec version / hash profile id / revision / circuit digest /
  canonical circuit bytes / point encoding / query 長 / VK 再 encode の検査は
  `prove` と同一で、失敗時の status も同一である。
- `circuit_digest` は `prepare` 時に受け取った `Circuit::digest()` を保持する。
  `prove_prepared` は `circuit.digest()` と一致しなければ witness を読む前に
  `RUSTCRYPTO_ERR_VERSION_MISMATCH` を返す。
- `pk_digest` は canonical `RCG16B2K` envelope bytes の SHA-256
  （domain `RCG16B2K-PK-DIGEST-v1\0` + 長さ u64 BE + bytes）である。同じ bytes
  からは同じ値になる cache/debug 用の識別子であり、暗号学的 commitment や
  security 境界ではない。PK は public material なので zeroize しない。
- `prove_prepared` の成功時出力は `prove` と同一の 276 B `RCG16B2P` である。
  witness の長さ・canonical encoding・assignment 失敗・`is_satisfied` 失敗・
  constraint cap・query 長不一致の status は `prove` と共通の `prove_with_key`
  経路で決まる。
- `Debug` は `circuit_digest` と `pk_digest` のみを表示し、PK 本体は表示しない。
- 秘密 witness の zeroize は従来どおり `Assigned` の `Drop` と `WipeAssignment`
  が担う。prepared key 自体は公開鍵素材である。

### 2. C ABI / Nim は追加しない

- `_key_prepare` / `_key_release` / `_prove_prepared` 等の C ABI symbol は追加
  しない。Nim wrapper、C header、WASM Worker、WASI/ICP adapter にも公開しない。
- これは v1 の prepared-key ABI の互換・復活ではない。opaque handle、release
  関数、プロセス間移送、永続化、ABI の status code 契約は存在しない。
- ADR 0118 の「prove は毎回 checked decode する」という C ABI 側の契約は
  維持する。cache を使えるのは Rust から直接呼ぶ consumer だけである。
- したがって既存 consumer の ABI/挙動は変わらない。Rust の追加 API を使う
  consumer だけが opt-in で cache の利益を得る。

### 3. parallel feature は native 専用の opt-in

Cargo feature `groth16-bls12381-parallel` を追加する。

```toml
groth16-bls12381-parallel = [
  "groth16-bls12381-prover",
  "ark-ec/parallel",
  "ark-groth16/parallel",
]
```

- `groth16-bls12381-prover` には含めない。既定の prover build と wasm build は
  serial のままである。
- `prove` と `prove_prepared` の両方が arkworks の feature 経由で parallel MSM
  の恩恵を受ける。wrapper 側に別の証明経路は作らない。
- arkworks の `parallel` は `std` を伴う。`ark-groth16/std` は
  `ark-relations/std` を有効化し、`tracing-subscriber 0.2` 系の既知 advisory が
  この opt-in build でのみ到達可能になる。既定 build / wasm には含めない。
- `wasm32-unknown-unknown` は parallel off（`groth16-bls12381-prover` のみ、
  または `groth16-bls12381` verify-only）で build する。rayon の thread は
  atomics 前提であり wasm の既定経路に持ち込まない。

### 4. synthesis allocation 最適化は非semantic

`Assigned::generate_constraints` で次を行う。opcode、cost table、parser、
circuit digest、witness の意味は変更しない。

- `slots` を `public + private + ops` で事前確保する。
- Merkle direction の所属判定を `BTreeSet` から `Vec<bool>` に置き換える。
- 各 op の `Vec<SlotVar>`（全引数の clone）を廃止し、`op.args()` を参照して
  `slots` を直接インデックスする。
- Merkle の direction 一時 `Vec` を固定長配列に置き換える。

制約数・制約式が不変であることは、`circuit_constraint_count` により
PRF bench 回路 **235**、T10 **21,212** を test で assert する。bench も同じ値を
測定し、異なれば失敗する。制約数を変える range/opcode 最適化は本 ADR の範囲外で
あり、行っていない（新 revision が必要）。

## Evidence

実測の詳細・生データは [Groth16 optimization evidence](../engineering/groth16-optimization.md)
に置く。要約（native x86_64、development fixed seed、`--release`）:

| case | mode | prove (parse) p50 / p95 | prove_prepared p50 / p95 | 改善 p50 / p95 |
|---|---|---:|---:|---:|
| prf (235 constraints) | serial | 258.764 / 295.926 ms | 92.149 / 130.173 ms | 2.81x / 2.27x |
| prf | parallel | 224.914 / 263.993 ms | 59.775 / 80.414 ms | 3.76x / 3.28x |
| t10 (21,212 constraints) | serial | 19,430.366 / 19,455.700 ms | 3,873.449 / 3,933.827 ms | 5.02x / 4.95x |
| t10 | parallel | 17,713.700 / 18,427.473 ms | 1,484.380 / 1,889.464 ms | 11.93x / 9.75x |

- PRF は 20 runs / warmup 2。T10 は重いため 3 runs / warmup 1（p95 は n=3 の
  最大値）。
- `prepare` 自体の p50 は PRF 165.258 ms（serial）/ 165.541 ms（parallel）、
  T10 16,213.542 ms（serial）/ 16,499.291 ms（parallel）。decode は並列化されない。
- cache は 2 回目以降の proof で元が取れる。T10 serial は
  `prepare + 1 proof = 16.21 + 3.87 ≈ 20.08 s` に対し `prove` 1 回 19.43 s で
  ほぼ同等、2 回目以降は約 5 倍速い。
- parallel の prepared proof は serial 比で PRF 約 1.54x、T10 約 2.61x 速い。
- setup も parallel で短縮した（PRF 92.066 → 49.971 ms、T10 4,705.613 →
  1,350.573 ms）。
- すべての honest proof が verify 0。同じ seed・同じ PK で `prove` と
  `prove_prepared` の proof bytes は一致した。
- actual constraints は全測定で 235 / 21,212 のまま。proof 276 B、VK 484 / 676 B、
  PK 69,956 / 6,203,284 B。

## Consequences

### 正の影響

- 同一 PK を再利用する Rust consumer は、checked decode を 1 回に抑えられる。
- T10 のような大きい回路で `prove` 時間の支配要因だった decode を分離でき、
  性能改善の内訳が明確になる。
- C ABI/Nim の契約・配布面は不変で、v1 prepared handle の復活もない。
- parallel は明示 opt-in に閉じ、wasm/既定 build の依存と挙動を変えない。

### 負の影響・制約

- `PreparedProvingKey` は Rust API のみで、Nim/C/WASM/ICP からは使えない。
- PK を 1 個しか proof しない場合は `prepare` の固定費でほぼ利得がない。
- parallel build は arkworks `std` と `tracing-subscriber 0.2` advisory を
  到達可能にする。native 専用 opt-in として分離する。
- synthesis allocation の単独効果は A/B 未測定（下記 NOT MEASURED）。
- T10 の測定は 3 sample であり、p50/p95 は参考値で信頼区間ではない。

## NOT MEASURED / non-claims

- **NOT MEASURED**: synthesis allocation 最適化だけの isolated A/B（最適化前
  コードでの同一条件再測定）。改善は PK cache と parallel の複合であり、
  allocation の寄与を分離していない。
- **NOT MEASURED**: PK cache の cold/warm 分離、fresh process 間のばらつき、
  長時間運用での RSS、並行スレッドからの同時 `prove_prepared`。
- **NOT MEASURED**: wasm32 / Browser Worker / WASI / ICP の p50/p95。parallel は
  wasm で使わない。
- **NOT MEASURED**: macOS arm64 / 他 CPU / mobile 実端末。
- **NOT MEASURED**: 本 ADR の数値を使った desktop / mobile 目標の一般化。
- 本 ADR は production の性能・安全性承認ではない。fixed seed の development
  setup であり、本番鍵・ceremony の証拠ではない。
- 第三者監査、独立暗号レビュー、ceremony / key provenance、release 承認、
  strict 128-bit の再評価は **Gate D** の未完了項目として維持する。
- 制約・depth・range・canonical 検査を性能のために弱めていない。
- 単一 `Fr` digest を strict 128-bit と表示しない。

## Supersedes / superseded

- ADR 0118 を置換しない。v2-only wire/API、prepared-key C ABI の削除、
  `prove` の checked decode 契約は維持する。
- 本 ADR は ADR 0118 が削除した v1 prepared-key API の互換を提供しない。
  新規の Rust-only cache API であり、同じ名前・同じ意味の ABI ではない。
- ADR 0110 の revision 1 wire/API は引き続き履歴（superseded by ADR 0118）。

## References

- Branch 124 ルール（V2-CUTOVER / H5 / §8）
- [ADR 0118](ADR-0118-groth16-bls12381-v2-cutover.md)
- [ADR 0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)
- [Groth16 optimization evidence](../engineering/groth16-optimization.md)
- [H5 v2 benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h5-v2-benchmarks.md)
- [H3 PRF benchmarks](https://github.com/dumblepy/nim-rustcrypto/blob/1709c0afd7adf5dcc7beb3611acc43e2327e95b7/docs/engineering/h3-prf-benchmarks.md)
- [H3 T10 constraints](../engineering/h3-t10-constraints.md)
