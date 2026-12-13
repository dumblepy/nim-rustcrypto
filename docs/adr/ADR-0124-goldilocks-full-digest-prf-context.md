# ADR 0124 — Goldilocks PRF の full-digest multi-context profile（revision 3）と AIR 8

状態: **Accepted / implemented (experimental)**。exact profile revision 3 と
native/bytes/trace/AIR/consumer 実装・内部回帰を完了した。第三者 KAT・外部
cryptanalysis・外部監査・production 承認は **NONE / NOT MEASURED**（Gate D）。
production / 実資産利用は未承認。

日付: 2026-12-12

関連:

- Branch 124 ルール（S01a/S01b: full-digest context、S02: 秘密鍵・entropy・
  zeroization）
- [ADR-0122](ADR-0122-goldilocks-prf-key-space-v2.md)（typed 3-element key、
  single-context revision 2。本 ADR は revision 2 を置き換えず併存させる）
- [ADR-0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)（keyed sponge with
  secret capacity の構成参考。BLS12-381 `Fr` profile であり互換でない）
- [Goldilocks PRF engineering](../engineering/goldilocks-prf.md)
- [Goldilocks spend_u128 + PRF×2](../engineering/goldilocks-spend-u128-prf.md)
- [PRF secret handling](../engineering/prf-secret-handling.md)

## Context

P1 の `SpendU128Prf`（AIR `7 / 1`）は、leaf の 4 Goldilocks limb を

```text
context = leaf[0] + B*leaf[1] + B^2*leaf[2] + B^3*leaf[3],  B = 2^32
```

で 1 field element に圧縮し、その 1 要素を revision 2 PRF に吸収していた。
Goldilocks では `B^2 = 2^32 - 1`、`B^3 = -1` である。この写像は 256-bit
空間から約 64-bit 空間への線形写像であり、**異なる canonical digest が同一
context になる**。例えば

```text
leaf_a = [0, 1, 0, 0]        -> context = 2^32
leaf_b = [2^32, 0, 0, 0]     -> context = 2^32
```

であり、両 leaf は canonical（`2^32 < p`）である。PRF 自体の入力が同一に
なるため、PRF 出力も同一になる。leaf は Merkle path で root に束縛されて
いるが、PRF の context binding としては 4 limb を保持していない。

ADR-0119/0122 の keyed sponge with secret capacity は、吸収する message の
長さを固定すれば同じ permutation のまま使える。Poseidon2 width 12 / rate 8 /
capacity 4 の再利用が可能であり、独自 permutation・round 変更・切詰めは不要
である。

## Decision

### 1. Exact profile revision 3（multi-context）

single-context revision 2 は残す。revision 3 は別 profile であり、相互変換・
fallback・再解釈をしない。

- `PRF_MULTI_REVISION = 3`
- `PRF_CONTEXT_ELEMS = 4`
- `PRF_MULTI_DOMAIN = 0x5052_4633`（ASCII `"PRF3"` big-endian）。
  revision 2 の `0x5052_4632`（`"PRF2"`）および revision 1 の
  `0x5052_4631`（`"PRF1"`）と分離する。
- `PRF_MULTI_MESSAGE_LEN = 1 + PRF_CONTEXT_ELEMS = 5`
- `PRF_MULTI_PROFILE = "RCC-P1/Goldilocks/Poseidon2-keyed-sponge/multi4/v3"`
- 初期 state は revision 2 と同じ `prf_initial_state`:
  `state[8] = key[0] + tag[0]`, `state[9] = key[1] + tag[1]`,
  `state[10] = key[2] + tag[2]`, `state[11] = 0`。rate 8 / capacity 4。
- message は `[domain, context[0], context[1], context[2], context[3]]`。
  Pad10 sentinel は rate lane 5（`PRF_MULTI_DOMAIN + 1`）、lane 6/7 は 0。
- 1 block、digest は `state[0..4]`（4 Goldilocks = 32 bytes）。

実装は `SpongeBlock::write_block` / `SpongeBlock::eval_block` を
`total_message_len = 5`、`domain = PRF_MULTI_DOMAIN` で呼ぶ。permutation・
round 定数・round 数・Pad10 規則は upstream のまま変更しない。

### 2. API

- `prf_native_multi(&PrfKey, Val, &[Val; 4]) -> Digest`
- `prf_bytes_multi(&[u8; 24], [u8; 8], &[[u8; 8]; 4]) -> Option<[u8; 32]>`
  （key 24 bytes、domain 1 要素、context 4 要素の canonical LE 検査。旧
  8-byte key 長は型で拒否）
- `write_prf_row_multi(&mut [Val], &PrfKey, Val, &[Val; 4]) -> Option<Digest>`
- `eval_prf_multi(builder, row, [AB::Expr; 3], domain, [AB::Expr; 4]) -> [AB::Var; 4]`
- `plonky3::mod` から re-export。

revision 2 の API は変更しない。`PRF_MULTI_REVISION` と `PRF_REVISION` を
混同しない。

### 3. Capacity / query bound / key policy

- capacity は 4 lane のまま。鍵は 3 lane（`key[i] + tag[i]`）、lane 11 は 0。
- 1 message block、1 permutation、digest 4 lane。multi-context 化によって
  permutation 呼び出し回数・query bound・capacity は変わらない。
- key は canonical Goldilocks 3 要素（`~192-bit` entropy、ADR-0122）。
- key policy（全ゼロ拒否、`key[i] + tag[i] == 0` 拒否）は revision 2 と同一で、
  回路ではなく API/caller policy。`PrfKey::generate_with` は policy を満たす
  まで全体を再抽選する（結果は `Result`、panic しない）。
- domain は固定 public 値。context は caller/AIR が拘束する wire であり、
  host-only 入力にしない。出力 4 limb は全要素を public または次 gadget に
  束縛する。

### 4. Consumer AIR 8 と旧 AIR 7 の隔離

`examples/plonky3-external-air`:

- `AIR_ID = 8`, `AIR_REVISION = 1`。`PUBLIC_COUNT = 33`、`TRACE_WIDTH = 655`
  （AIR 7 の 657 から、専用 context 列 2 本を削除）。
- PRF 行で leaf 4 limb を直接 `eval_prf_multi` に渡す。lane 選択は
  `context[i] = leaf0[i] + step*(leaf1[i] - leaf0[i])`。
- `write_prf_row_multi` で trace を書く。public `prf_0`/`prf_1` 4 limb 束縛、
  key/domain 拘束、selector schedule、Merkle32×2 / u128 / shared root /
  hiding / soundness は維持。
- descriptor の AIR ID/digest/layout を新規固定
  （`layout_digest = p3-spend-u128-prf-layout-v2-0001`,
  `context_digest = rustcrypto-p3-spend-u128-prf02v1`）。
- `LEGACY_WEAK_AIR_ID = 7`。C ABI dispatch は `(6,1) => SpendU128`,
  `(8,1) => SpendU128Prf` のみで、`(7,1)` は明示拒否。Nim の AIR 定数も 8 に
  更新し、7 を削除。
- 旧線形圧縮で同一 context になる異なる canonical digest の回帰 vector を
  native/byte/AIR test に追加。

測定値（1 回の debug build、p95 ではない）: constraints **2432**、
max degree **8**、proof **521323 bytes**、descriptor digest
`5b80333fea44ed5f038b106820770e3d9950a0e7a2dafee4076e5fefbf475500`。

## Consequences

### 正の影響

- 4 limb 全体が canonical order で PRF に吸収され、旧 4-to-1 線形写像の
  collision を継承しない。切詰め・独自圧縮・独自 permutation はない。
- permutation / rate / capacity / round 数 / 定数を変更しない。AIR 制約数は
  revision 2 の core 372 / public binding 込み 376 と同一。
- AIR 7 は registry から削除され、弱い binding が正規 composite として
  提供されない。旧 identity は fail closed。

### 負の影響・制約

- AIR 8 は新しい descriptor digest・layout・proof fixture を持ち、AIR 7 の
  proof/public と互換でない。既存 AIR 7 consumer は明示的に移行が必要。
- message 長が 2 から 5 に増えるが、1 block に収まるため block 数・
  permutation 回数は増えない。
- revision 3 は multi-context 専用であり、single-field context の revision 2
  を置き換えない。両者を混在・自動変換しない。
- 第三者 KAT・外部 cryptanalysis・監査・release 承認は未了（Gate D）。

## Evidence（内部実測）

| evidence | status | 値 / 出典 |
|---|---|---|
| profile revision / domain / message len | DONE | `3`, `0x5052_4633`, `5` |
| native KAT（独立参照一致） | DONE | 10 vector、`default_goldilocks_poseidon2_12` 直接参照と一致 |
| multi AIR honest / mutation | DONE | key 3 limb、domain、context 4 limb、public digest 4 limb、最終 state |
| constraint count | MEASURED | core **372**、public binding 込み **376** |
| collision regression | DONE | 旧 linear context が等しい 2 leaf の revision 3 digest が異なる |
| consumer AIR | DONE | AIR 8、width 655、constraints 2432、proof 521323B |
| legacy isolation | DONE | `(7,1)` / `(7,2)` 拒否、Nim 定数 8 |
| 第三者 KAT / 外部監査 / production | NONE | Gate D |

再現コマンド:

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-s01 \
  cargo test --locked --no-default-features --features plonky3 --test plonky3_prf
CARGO_TARGET_DIR=/tmp/opencode/target-s01 \
  cargo test --locked --no-default-features --features plonky3 --test plonky3_prf_independent_kat
CARGO_TARGET_DIR=/tmp/opencode/target-s01 \
  cargo test --locked --no-default-features --features plonky3 --lib plonky3
cd /application/examples/plonky3-external-air
cargo test --locked --test spend_u128_prf
cargo test --locked --test spend_u128_prf_matrix
cargo test --locked --test spend_u128_prf_ffi
```

## Non-goals / 残リスク

- 独自 permutation・round 削減・定数変更・切詰め・線形圧縮はしない。
- BLS12-381 の keyed-sponge profile、P2 Pasta PRF、unkeyed application hash と
  互換にしない。
- leaf digest の collision/preimage 耐性と PRF の識別不能性を混同しない。
- 第三者 KAT、外部 cryptanalysis、audit mapping、ceremony / key provenance、
  release / production 承認は Gate D の残課題である。
- cross-runtime（Nim/FFI、Node/WASM、実 Worker、WASI、PocketIC）、性能統計、
  実 proof の完全な matrix は S04/S08/S09/S10 の範囲である。
