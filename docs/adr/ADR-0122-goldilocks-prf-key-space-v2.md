# ADR 0122 — Goldilocks PRF key space revision 2（typed 3-element key）

状態: **Accepted / implemented (experimental)**。exact profile revision 2 と
native/AIR/consumer 実装・内部回帰を完了した。第三者 KAT・外部 cryptanalysis・
外部監査・production 承認は **NONE / NOT MEASURED**（Gate D）。production /
実資産利用は未承認。

日付: 2026-12-12

関連:

- Branch 124 ルール（R01a–R01c: Goldilocks PRF 鍵空間是正）
- [ADR-0119](ADR-0119-h3-poseidon-keyed-sponge-prf.md)（keyed sponge with
  secret capacity の構成参考。BLS12-381 `Fr` / `RCCIRB2` の profile であり、
  本 ADR の Goldilocks/Plonky3 profile とは互換でない）
- [ADR-0116](ADR-0116-experimental-hash-profile-selection.md)（experimental
  hash profile の位置づけ）
- [Goldilocks PRF engineering](../engineering/goldilocks-prf.md)

## Context

P1 / Goldilocks の field-native PRF は、公表された keyed sponge with secret
capacity を `p3-goldilocks 0.8.0` の pinned
`default_goldilocks_poseidon2_12` に instantiate したものである。revision 1 は
鍵を単一 Goldilocks 要素（8 bytes / `~64-bit`）で表現していた。

Goldilocks modulus は `p = 2^64 - 2^32 + 1` であり、単一要素の entropy は
`log2(p) ~= 63.999999999664` bits である。これは文書の「128-bit 以上の鍵
entropy」要件を満たさない。2 要素でも `~128 - 2^-32` bits であり、厳密な
128-bit 要件に対して余裕がない。また、弱い旧 profile を安全な PRF として
提供し続けることは、fallback・混在・自動変換の温床になる。

capacity は 4 lane のまま変更しない。鍵 lane を増やすことは capacity の
サイズ変更ではなく、既存 capacity の秘密初期値の埋め方の変更である。capacity
を根拠なく増減すると、pinned permutation の仮定・制約数・profile identity が
変わるため、3 lane を鍵に使い 1 lane をゼロのまま残す。

## Decision

### 1. Exact profile revision 2

- `PRF_REVISION = 2`
- `PRF_KEY_ELEMS = 3`（`PrfKey` は 3 個の Goldilocks 要素 = 24 bytes）
- `PRF_DOMAIN = 0x5052_4632`（ASCII `"PRF2"` big-endian）。revision 1 の
  `0x5052_4631`（`"PRF1"`）と分離する。
- `PRF_CAPACITY_TAG_ASCII = b"RCG-GOLDILOCKS-PRF-CAP/v2"`（25 bytes）
- `PRF_CAPACITY_TAGS: [Val; 3]` は上記 ASCII の offset 0, 8, 16 の 8-byte
  chunk を little-endian `u64` として `Val::new` したもの。3 つは相異なり
  非ゼロである。
- initial state（12 lane）:
  `state[8] = key[0] + tag[0]`, `state[9] = key[1] + tag[1]`,
  `state[10] = key[2] + tag[2]`, `state[11] = 0`。
- rate 8、message は従来どおり Pad10 で `[domain, context]`、
  `PRF_MESSAGE_LEN = 2`、1 block、digest は `state[0..4]`。

### 2. Key generation / encoding / policy

- `PrfKey::generate_with(fill)` は各 limb について 8 bytes を fill し、
  little-endian `u64` が `p` 未満なら採用、以上なら再抽選する rejection
  sampling。fill 失敗は `None`、各 limb 1024 回超過も `None`。部分鍵は返さない。
- `PrfKey::generate()` は `rand10::rng()`（OS CSPRNG）を使う。native のみ
  compile し、`wasm32` では `generate_with` + WebCrypto/getrandom を要求する。
- canonical encode/decode は 24 bytes（3 x 8 bytes LE）。1 limb でも
  `>= p` なら全体を拒否する。
- `prf_key_is_acceptable` / `validate_prf_key` は全 limb ゼロの鍵と、
  いずれかの lane で `key[i] + tag[i] == 0` になる鍵を拒否する。
- 回路は任意の canonical key を受け入れる。policy は caller/API の責務で
  あり、回路制約と混同しない。

### 3. Key entropy

各 limb は canonical range 上一様であり、`log2(p) ~= 63.999999999664` bits。
3 limbs で `3 * log2(p) ~= 191.999999998992` bits。これは 128-bit 要件を満たす。
rejection sampling の棄却率は `(2^64 - p) / 2^64 ~= 2.3283064359965952e-10` で、期待
draw 数は limb あたり約 `1.0000000002328306`。3 limbs は容量 4 lane を変えずに
128-bit を明確に超える最小の候補である。

### 4. API / profile compatibility

新 API:

- `prf_initial_state(&PrfKey) -> [Val; STATE_WIDTH]`
- `prf_native(&PrfKey, Val, Val) -> Digest`
- `prf_bytes(&[u8; 24], [u8; 8], [u8; 8]) -> Option<[u8; DIGEST_BYTES]>`
- `write_prf_row(&mut [Val], &PrfKey, Val, Val) -> Option<Digest>`
- `eval_prf(builder, row, [AB::Expr; 3], domain, context) -> [AB::Var; 4]`

旧 1-element API（`prf_native(key: Val, ...)`、`prf_bytes(key: [u8; 8], ...)`、
`write_prf_row(..., key: Val, ...)`、`eval_prf(..., key: AB::Expr, ...)`）は
削除した。互換 shim、fallback、自動変換は作らない。旧 profile を利用する
consumer はコンパイルエラーとなり、弱い profile が暗黙に使われることはない。

## Consequences

### 正の影響

- 鍵 entropy が `~192-bit` となり、文書の 128-bit 要件を満たす。
- capacity 4 lane・pinned permutation・round 数・定数を変更しない。
- AIR constraint count は 372（public binding 込み 376）のまま不変。
- domain を `"PRF2"` に分離し、revision 1 の出力と混同しない。

### 負の影響・制約

- 旧 1-element key の API・wire・fixture は利用できない。移行は明示的な
  key 再生成を伴う。
- `generate()` は wasm32 で利用できない。browser 側は `generate_with` と
  WebCrypto/getrandom の実装が必要。
- 鍵 entropy の 128-bit は暗号学的な識別不能性の証明ではない。PRF 仮定は
  引き続き ideal-permutation model と pinned Poseidon2 の仮定に依存する。
- 第三者 KAT・外部 cryptanalysis・監査・ceremony・release 承認は未了。

## Evidence（内部実測）

| evidence | status | 値 / 出典 |
|---|---|---|
| profile revision / domain / tags | DONE | `PRF_REVISION = 2`、`PRF_DOMAIN = 0x5052_4632`、tag 3 個は相異なり非ゼロ |
| native KAT（独立参照一致） | DONE | 8 vector、`p3_goldilocks::default_goldilocks_poseidon2_12` を直接呼ぶ参照と `prf_native` が一致 |
| AIR honest / mutation | DONE | key lane 0/1/2、domain、context、public digest limb、最終 state の mutation を拒否 |
| constraint count | MEASURED | core **372**、public binding 込み **376**（`get_symbolic_constraints`） |
| key generation | DONE | rejection sampling（範囲外値の再抽選）、fill 失敗、1024 回上限、native `generate()` smoke |
| canonical bytes / policy | DONE | 24-byte 往復、非canonical 拒否、全ゼロ・capacity collision 拒否 |
| consumer AIR | DONE | `examples/plonky3-external-air/tests/prf.rs` 3 key columns、honest/mutation/canonical/policy |
| 第三者 KAT / 外部監査 / production | NONE | Gate D |

再現コマンド:

```sh
cd /application/rustcrypto-ffi
CARGO_TARGET_DIR=/tmp/opencode/target-r01 \
  cargo test --locked --no-default-features --features plonky3 --test plonky3_prf
CARGO_TARGET_DIR=/tmp/opencode/target-r01 \
  cargo test --locked --no-default-features --features plonky3 --lib plonky3
CARGO_TARGET_DIR=/tmp/opencode/target-r01 \
  cargo check --locked --no-default-features --features plonky3 \
  --target wasm32-unknown-unknown
cd /application/examples/plonky3-external-air
cargo test --locked --test prf
cargo check --locked --lib
```

## Non-goals / 残リスク

- 独自 permutation・round 削減・定数変更はしない。
- BLS12-381 の keyed-sponge profile（`RCCIRB2` / `Fr` / 単一 Fr 出力）と
  互換にしない。ADR-0119 は構成の参考であり、本 ADR の profile ではない。
- 第三者 KAT、外部 cryptanalysis、audit mapping、ceremony / key provenance、
  release / production 承認は Gate D の残課題である。
- 統計的性能測定、cross-runtime（Node WASM / Browser Worker / WASI /
  PocketIC）、実 proof への統合は R01c の範囲外であり、R06–R11 で扱う。
