# PRF secret handling（P1 / P2 / P3）

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


Status: **experimental**. 本ドキュメントは PRF 鍵・entropy・zeroization の
現状を記録する。暗号学的監査・第三者 KAT・production 承認ではない（Gate D）。
資産の所有権、nullifier uniqueness、note encryption は **非目標**であり、
本ドキュメントもそれを主張しない。

対象:

- P1 (Goldilocks / Plonky3): `rustcrypto-ffi/src/plonky3/application_prf.rs`、
  `examples/plonky3-external-air/src/spend_u128_prf.rs`
- P2 (Pasta / Halo2): `examples/zakura-external-circuit/src/prf.rs`
- P3 (BLS12-381 / Groth16): `rustcrypto-ffi/src/groth16_bls12381_hash.rs`

## 1. 鍵 policy の要約

| profile | key 型 / 長さ | policy（API/caller） | 回路側 |
|---|---|---|---|
| P1 revision 2 | `PrfKey` = 3 Goldilocks (~192-bit) | 全ゼロ拒否、`key[i] + tag[i] == 0` 拒否 | 任意の canonical key |
| P1 revision 3 | 同じ `PrfKey` | 同左 | 任意の canonical key |
| P2 | 単一 Pasta `Fp`（CSPRNG で canonical 生成） | `key == 0`、`key + CAPACITY_TAG == 0`、Merkle domain capacity との一致を拒否 | 任意の canonical key |
| P3 | 単一 BLS12-381 `Fr` | `key == 0`、`key == -CAP_TAG`、`key + CAP_TAG == 3`（Merkle domain tag との cross-mode collision）を拒否 | 任意の canonical key |

policy は「公開 capacity になる鍵」「既知の domain と衝突する鍵」を API 境界で
落とすものであり、回路 statement の一部ではない。回路は canonical key を
受け入れる。したがって、アプリケーションが policy を省略した場合に回路が
守るのは canonical 性と keyed-sponge の関係だけである。

P1 の domain は固定 public 値（revision 2 `PRF_DOMAIN = 0x5052_4632`、
revision 3 `PRF_MULTI_DOMAIN = 0x5052_4633`）。context は caller/AIR が
拘束する wire であり、host-only 入力にしてはならない。

## 2. entropy 生成と失敗経路（P1）

- `PrfKey::generate_with<F: FnMut(&mut [u8]) -> bool>(fill)` は
  `Result<PrfKey, PrfKeyError>` を返す。
  - `fill` が `false` → `PrfKeyError::EntropyFailure`。
  - 各 limb 1024 回の rejection sampling 超過 →
    `PrfKeyError::RejectionExhausted`。
  - 3 limb を sampling した後、key policy を満たさなければ **全体を再抽選**
    する。上限は 1024 回の whole-key attempt。超過は
    `RejectionExhausted`。部分鍵は返さない。
- `PrfKey::generate()` は native のみ（`feature = "rand10"`,
  `not(target_arch = "wasm32")`）。`rand10::rngs::SysRng` の
  `try_fill_bytes` を使い、OS entropy 失敗を `EntropyFailure` に変換する。
  例外/panic にしない。
- `wasm32` では `generate()` を compile しない。呼び出し側は
  `generate_with` に WebCrypto / `getrandom` を渡す。
- 同じ方針は P1 composite の `ProverAir::decode_witness` にも及ぶ。鍵は
  24-byte canonical 入力として decode され、非canonical は
  `P3Error::InvalidWitness`、長さ不正は `InvalidLength` で fail closed。

## 3. zeroization の実装範囲（P1）

実装済み（best-effort）:

- `PrfKey` は `Copy` ではない。複製は明示 `Clone` のみ。
- `impl Drop for PrfKey` が所有する 3 limb を
  `core::ptr::write_volatile(..., Val::ZERO)` で上書きし、
  `compiler_fence(SeqCst)` を置く。
- `impl Zeroize for PrfKey` と `impl ZeroizeOnDrop for PrfKey`。
- `Debug` は `PrfKey(<redacted>)` のみを出し、limb 値を出さない。
- `generate_with` の各 8-byte sampling buffer、拒否された limbs、失敗時の
  limbs は zeroize される。
- `from_canonical_bytes` は 24-byte の local copy を zeroize する
  （呼び出し側が渡した配列のコピーは呼び出し側の責任）。
- `prf_bytes` / `prf_bytes_multi` は内部で作る `PrfKey` を drop で zeroize し、
  multi の decode 一時配列も zeroize する。
- `application::prove` は witness `Vec<u8>` を
  `zeroize::Zeroizing` で包み、trace 構築後に drop する。

P1 composite の trace は鍵を witness column として保持する。
`RowMajorMatrix<Val>` は Drop で zeroize しないため、**成功経路の trace
メモリは通常の解放に委ねられる**。これは既知の残ギャップであり、全メモリ
消去の保証ではない。

## 4. FFI / Nim / WASM の lifecycle

- C ABI（`rustcrypto_plonky3_app_prove`）は witness を呼び出し側の
  pointer/length として **借用** する。所有権は移動しない
  （project.mdc SYW-FFI-003）。
- Rust 側は witness を `Vec<u8>` にコピーし、`Zeroizing` で drop する。
  `PrfKey` は decode 後の local `keys` 配列に存在し、drop 時に zeroize される。
- 失敗時は status code のみを返し、秘密・部分出力を返さない。診断ログ・
  エラー文字列に鍵 limb を含めない。
- Nim 側は `seq[byte]` / `string` を caller buffer として渡す。Nim の
  copy、GC、文字列 interning、例外メッセージは Rust から消去できない。
- WASM 側は JS/TS の `Uint8Array` と WASM linear memory のコピーが残り得る。
  GC 後のメモリ再利用も保証されない。P1 の AIR 8 はこの crate では
  `wasm32-unknown-unknown` の compile check までで、runtime の secret
  lifecycle は S04/S09 の範囲である。
- Node / Worker / WASI / PocketIC の runtime 経路も同様に、各 layer の
  copy を消去しない限り zeroization は部分的である。

## 5. P2 / P3 の既知欠陥（最小限の扱い）

- P2 (`zakura-external-circuit/src/prf.rs`): key は `Fp` の値渡しで
  `Copy` であり、専用の `Drop`/`Zeroize`、`Debug` redaction、生成 API の
  `Result` 化は未実装。`validate_key` の policy と CSPRNG 生成は caller 責務。
  本ブランチの変更対象外であり、ここでは欠陥として記録する。
- P3 (`groth16_bls12381_hash.rs`): key は `Fr` の値渡しで、専用の
  zeroization はない。`validate_prf_key` の policy は実装済み。R1CS
  witness の secret lifecycle は既存の Groth16 経路に依存する。
- いずれも「既知の欠陥を隠さない」ために列挙する。S02 の変更範囲
  （P1 の `PrfKey`）を超える修正は行っていない。

## 6. 非保証（MUST NOT と誤解しないこと）

- zeroization は **best-effort** である。compiler の register spill、最適化、
  allocator の再利用、上流 crate、FFI、Nim、JS/WASM のコピーにより、秘密の
  全コピー消去は保証しない。
- `to_canonical_bytes` が返す 24 bytes は呼び出し側所有であり、この型は
  後から消去できない。
- メモリダンプ、core dump、swap、GPU/周辺デバイス、OS の snapshot は対象外。
- timing / cache / power side-channel の定数時間性は主張しない。
- PRF は ownership、nullifier uniqueness、二重使用防止、note encryption を
  保証しない。これらは別の statement / 台帳 / プロトコルの責務である。
- 暗号学的識別不能性は pinned Poseidon2 と ideal-permutation model の仮定に
  依存し、本ドキュメントはそれを証明しない。

## 7. 検証

`rustcrypto-ffi` の `application_prf` unit test で以下を確認する:

- `Debug` が `PrfKey(<redacted>)` を返し limb 値を含まない。
- `Zeroize::zeroize` 後、所有 limb がすべて 0 になる。
- `generate_with` の `fill(false)` → `EntropyFailure`。
- 常に範囲外を返す `fill` → `RejectionExhausted`（1024 回で停止）。
- 全ゼロ鍵 / capacity collision 鍵を返す script → 全体再抽選後に受理。
- 非canonical 24-byte key、非canonical domain/context の拒否。
- 24-byte 固定長（旧 8-byte key は型で拒否）。

composite 側は `examples/plonky3-external-air/tests/spend_u128_prf*.rs` で
非canonical key、短長 witness、鍵 limb mutation、real prove/verify を確認する。
