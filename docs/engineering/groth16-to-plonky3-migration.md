# Groth16/R1CS から Plonky3 external AIR への statement 移行ガイド

> **Historical / superseded（ADR-0126）:** 本書は旧テスト基盤・旧ランタイム時点の記録である。
> 記載された Node / Node WASI / Chromium Worker / Playwright / wasm-bindgen /
> PocketIC のコマンド・実行結果・測定値は歴史的証跡として保持し、現在のテスト実行経路や
> 継続保証ではない。現在の手順は [test-platform-runbook.md](test-platform-runbook.md)、対応範囲は [wasi-capability-table](wasi-capability-table.md) を参照する。
> Wasmer/WASI は Browser / Web Crypto / ICP host API / PocketIC の実行を保証しない。


> **2026-12-11 規範的追補:** H-FRI は [ADR-0115](../adr/ADR-0115-bls12381-hash-profile-review.md) に従い P1 Goldilocks の単一 u128 2-in/2-out + 2 Merkle32 shared-root AIR、P2 Pasta の同等 compile-time external circuit を実装する。既存の個別試験で完了としない。PRF は標準 keyed construction を独立実装し H-FRI を止めない。以下は旧実装実績。新 descriptor/profile、全制約・負例・target 検証を追加する。


- 日付: 2026-12-10
- 対象 branch rule: #119（G3 必須成果物）
- 位置づけ: **設計・移行手順と参照実装の記録**。監査済み・本番保証の資料ではない。
- 実証用 crate: `examples/plonky3-external-air`
- 追加した synthetic statement: `examples/plonky3-external-air/src/cubic.rs`

この文書は、既存の Groth16/BLS12-381（または legacy BN254）向け R1CS 回路を、
Plonky3 application profile の external AIR へ**同じ意味の statement として再実装**
するための手順を定義する。R1CS と AIR は形式的に同一の制約系ではない。
本移行は「証明系の置換」ではなく「statement の再設計と再証明」である。

> 最重要: **旧 Groth16 proof を新しい AIR proof として受理してはならない（MUST NOT）。**
> 逆に、新しい AIR proof を旧 Groth16 verifier に渡してもならない。
> wire、profile、circuit digest、公開入力の意味がすべて異なるため、
> 片方向の互換性・暗黙の fallback・自動変換を設けない。

---

## 0. 結論（移行の不変条件）

1. 旧 R1CS の witness をそのまま新 AIR の witness として解釈しない。
2. 旧 `Fr`（BLS12-381 Fr / BN254 Fr）のバイト列を Plonky3 の `Val`（Goldilocks）として
   `Val::new(bytes)` で読まない。剰余環が異なる。
3. 整数・range・Merkle・value conservation は「limb + carry + boolean」で再拘束する。
   体の加減算で整数の意味を近似しない。
4. 公開入力は verifier 呼び出し側が独立に構築し、proof 同梱の VK/digest を承認根拠にしない。
5. descriptor（`AirDescriptor`）と digest を trusted code に pin し、承認済み circuit
   registry に登録する。未知の `(air_id, revision)` は decode 前に拒否する。
6. 性能・監査・暗号学的 security claim は、この文書では **NOT MEASURED** と明示する。

---

## 1. Source IR（`RCCIRB1`）の意味抽出

対象 IR は `rustcrypto-ffi/src/groth16_circuit.rs` の `RCCIRB1\0` である。
legacy BN254 の `RCCIR01` とは非互換であり、相互変換しない。

### 1.1 wire / slot モデル

- slot 順序は ABI の一部:
  1. public slots（`Circuit::public(index)`）
  2. private slots（`Circuit::private(index)`）
  3. 各 op の結果 slot（命令順）
- op の引数は**それより前の slot だけ**を参照できる（forward reference 禁止）。
- 定数は canonical 32-byte big-endian BLS12-381 `Fr`。
  `fr_from_be` は modulus 以上を reject し、暗黙 reduction しない。
- `bounded_sum` は IR 上の糖衣であり、実体は
  `range(value)` → `add` → `range(running_sum)` の合成である。

### 1.2 op と意味

| tag | op | 意味 | 移行時の注意 |
|---|---|---|---|
| 0 | `constant` | 定数 `Fr` | limb 展開して定数として固定。`Val` へ直接変換しない |
| 1 | `add` | `c = a + b`（`Fr`） | 整数として扱うなら limb 加算 + carry |
| 2 | `mul` | `c = a * b`（`Fr`） | 整数積は limb 畳み込み + carry。体の 1 制約では済まない |
| 3 | `equal` | `a == b` | limb ごとの差の zero 判定。体の差分 1 個に縮約しない |
| 5 | `range(value, bits)` | `< 2^bits` | bit 分解 + boolean + recompose。`bits` は `aux` |
| 6 | `select(sel, yes, no)` | `sel ∈ {0,1}`、`out = no + sel*(yes-no)` | selector の boolean canonicality を明示 |
| 4 | `poseidon` | 現 profile revision では未定義 | silent fallback せず明示 error |
| — | `merkle_root` / `prf` | 現 profile revision では未定義 | 同上 |

`Circuit::push` の cost model（constant 1、add/mul/equal 2、range 768、select 6）は
R1CS 制約数・合成時間の見積りであり、AIR の trace 行数・制約数へそのまま写像されない。
AIR 側では `AirShape` と実測で再計測する。

### 1.3 意味抽出の手順

1. slot 依存グラフを作り、public slot を根、private slot を葉として到達可能性を分類する。
2. 最終的に公開される値（`equal` の片側、または公開 slot と連結される値）を確定する。
3. 各 op を「整数意味」か「体意味」かに分類する。
   - value conservation、range、Merkle index/direction は整数意味。
   - 体上の算術（cubic など）は体意味。
4. 中間 slot を trace 列（witness 列）へ昇格し、各 op を多項式制約へ変換する。
5. 不要な中間値は消去してよいが、**公開値との束縛**と**未使用 public の禁止**を維持する。

---

## 2. Field / limb schema

### 2.1 体が異なることの明示

- Groth16/BLS12-381 の `Fr`: BLS12-381 scalar field（約 255-bit）。
- legacy Groth16/BN254 の `Fr`: BN254 scalar field（約 254-bit）。
- Plonky3 example profile の base field: Goldilocks
  `p = 2^64 - 2^32 + 1`（`rustcrypto-ffi/src/plonky3/config.rs` の `Val`）。

**BLS12-381 Fr と BN254 Fr は Plonky3 の field ではない。**
したがって次を行ってはならない（MUST NOT）。

- `Fr` の 32-byte を `Val::new(u64::from_le_bytes(...))` で読み替える。
- 体の加算・乗算の結果が一致することをもって整数関係の移行完了とする。
- modulus を法とする reduction を AIR 内の整数検査の代わりにする。

### 2.2 limb 表現

- limb は 16-bit unsigned（`application_uint.rs` の `LIMB_BITS = 16`）。
- 256-bit 値は 16 limbs、128-bit 値は 8 limbs、64-bit 値は 4 limbs。
- limb は下位から順に並べ、各 limb を boolean bit 列で分解して `< 2^16` を拘束する
  （`assert_range_16`, `eval_limb_bits`, `fill_range_bits`）。
- リトルエンディアンのバイト列は 2 バイトずつ limb へ写像する
  （`decode_limbs` / `encode_limbs`）。最初のバイトが下位バイト。
- 値の同一性は「limb 列の一致」で判定する。単一 `Val` の等値で代用しない。

### 2.3 carry と reduction-free check

加算 `c = a + b`（各 `N` limbs）:

```
a_i + b_i + carry_i = c_i + 2^16 * carry_{i+1}     (i = 0..N-1)
carry_0 = 0
carry_i ∈ {0,1}
最後の carry は桁あふれ方針に応じて 0 または明示的に保持
```

減算・checked sub も同様に borrow を boolean で拘束する。
`application_uint.rs` の `assert_checked_add` / `assert_checked_sub` /
`fill_checked_add` / `fill_checked_sub` を再利用する。

乗算 `c = a * b` は limb 畳み込み:

```
Σ_{i+j=k} a_i*b_j + carry_k = c_k + 2^16 * carry_{k+1}
```

を各 `k` で拘束し、carry の範囲と最終桁を固定する。degree が上がるため
`AirShape.max_constraint_degree` と `quotient_chunks` を実測で更新する。

**reduction-free の意味**: 体の modulus で折り返す検査を整数検査に使わない。
各 limb が範囲内で、carry 連鎖が両端まで拘束されていることを確認する。
「witness デコーダが `2^128` を表現できないから range 制約は不要」という主張は
不正である。decode 時の reject は range 制約の健全性の証明ではない。

### 2.4 定数

IR の定数 `Fr` は、まず canonical 32-byte を検証し、次に statement 側で
limb 列へ展開して定数として固定する。Plonky3 の `Val` へは「その体で意味を持つ
値」だけを移す。BLS Fr の定数を Goldilocks の値として再利用しない。

---

## 3. op → AIR 制約の対応

以下は合成 gadget の設計指針であり、実装は
`rustcrypto-ffi/src/plonky3/application_uint.rs` と各 example AIR を参照する。

| R1CS op | AIR 制約 | 実装パターン |
|---|---|---|
| `constant` | 定数 limb を trace に固定、または制約内の定数として使用 | `Val::from_u16` / limb 配列 |
| `add` | limb 加算 + carry 等式、carry boolean | `assert_checked_add` |
| `mul` | limb 畳み込み + carry、最終桁の範囲 | 手書き carry 連鎖（example では未使用） |
| `equal` | limb ごとの差を zero-test、全 limb の AND | `assert_all_zero`, `assert_zero_test`, `fill_all_zero` |
| `range(bits)` | bit 分解、bit boolean、limb recompose、上位 bit の bound | `assert_range_16`, `fill_range_bits` |
| `select` | `s ∈ {0,1}`、`out_i = no_i + s*(yes_i - no_i)` | `assert_select`, `fill_all_zero` 系 |
| `bounded_sum` | 各 summand と各 running sum に range を適用 | IR と同じ順序で合成 |

### 3.1 boolean / selector canonicality

- `assert_bool(x)` は `x*(x-1) = 0`。selector、dummy、direction、carry に適用する。
- boundary selector（`when_first_row` / `when_last_row`）は正規化されない多項式である。
  算術に使うときは trace 上の pinned flag と併用する
  （`deposit.rs` の「Boundary selectors are generally unnormalized polynomials」）。
- dummy / inactive lane は「一意な空入力」を強制する。
  - dummy flag は boolean。
  - dummy 時の note word、sibling、direction は canonical zero。
  - 非 active 行の lane cell は zero。
- `select` の selector が 2 以上なら boolean 制約で reject する。

### 3.2 range / carry の合成

- `range` は「limb が `< 2^16`」と「bit が boolean」と「recompose 一致」の 3 点で拘束する。
- 16 の倍数でない bit 長は、上位 limb に追加の bound を置く。
- add/sub の carry/borrow は各段で boolean とし、最終段の桁あふれを
  statement の仕様（reject か保持か）に固定する。
- value conservation の総和は数学的整数として定義する。`u128` に収まらない総和は
  limb/carry で表現するか、明示的に reject する仕様を先に固定する。

---

## 4. 公開入力の束縛

1. 公開値は `AirDescriptor.public_schema` の順序・encoding で固定する。
2. `AirShape.public_count` は schema から計算した field 数と一致しなければならない
   （`AirDescriptor::validate`）。
3. verifier は `application::encode_public_values` で独立に envelope を作り、
   `application::verify` へ渡す。proof 内の値を公開入力の根拠にしない。
4. AIR 制約は**すべての public field を参照**しなければならない。
   `engine::register` は未参照 public を `InvalidParameter` で拒否する。
5. multi-limb の公開値（u128 等）は、limb ごとに public と束縛する。
   体の 1 field に縮約した値を public にして、残り limb を witness に残さない。
6. 公開 schema を変更したら `air_revision` と digest を更新する。同じ revision で
   意味を変えてはならない。

公共 envelope の header（62 bytes）:

```
magic 0..8 | envelope version 8..10 | profile id 10..14 | profile revision 14..18
| air id 18..22 | air revision 22..26 | descriptor digest 26..58 | body length 58..62
```

public body は `public_count * 8` bytes の canonical field encoding。

---

## 5. Merkle32 statement

参照実装: `examples/plonky3-external-air/src/merkle_pair.rs`（depth 32、2 path、shared root）と
`examples/plonky3-external-air/src/spend.rs`（合成）。

- 深さは固定 `MERKLE_DEPTH = 32`。path 長を witness の長さだけで短縮しない。
- 各 level で current node、sibling、direction を拘束し、次 level の current を
  hash 出力へ束縛する。
- direction は boolean。dummy lane は空入力（zero leaf / zero sibling / zero direction）に固定する。
- 少なくとも 1 lane は active。両 lane dummy を許さない。
- shared root は public。active lane の終端 hash を root に束縛する。
- dummy lane は membership を主張しないため、root 束縛の扱いを仕様に明記する。
- hash は profile の Poseidon2（`application_hash`）を使う。
  **BN254 Poseidon のパラメータを再利用しない（MUST NOT）。**
- post-terminal（step >= 32）の padding 行は lane cell を zero に固定する。

---

## 6. 2-in/2-out value conservation

参照実装: `examples/plonky3-external-air/src/spend.rs`（AIR id 4 revision 1）、
`spend_v2.rs`（revision 2）。

- 入力 note 2 個、出力 note 2 個、fee を公開値として持つ。
- 各 amount を limb 化し、`in0 + in1 = out0 + out1 + fee` を carry 付きで拘束する。
- 途中の running sum も range し、桁あふれを reject する。
- 入力 tag（nullifier 相当）と出力 commitment は domain-separated hash で束縛する。
- 2 入力の tag が等しい場合は distinctness gadget で reject する
  （replay 防止の一部。アプリ側の所有権・二重使用防止をこの fixture だけで保証しない）。
- dummy 入力は「一意な空 note」に固定し、非 active の key/rho/amount を zero にする。
- amount の増額（out > in + fee）と overflow を負例で reject する。
- `spend.rs` は例示用の synthetic statement であり、実資産の note/root/nullifier 移行は
  consumer の別責務である。

---

## 7. descriptor / digest pinning と approved-circuit registry

### 7.1 `AirDescriptor`

`rustcrypto-ffi/src/plonky3/descriptor.rs` の `AirDescriptor` は trusted Rust code が所有する。

| field | 役割 |
|---|---|
| `air_id`, `air_revision` | registry の identity。0 は不可、revision は意味変更ごとに更新 |
| `source_digest` | crate の全 `src/*.rs` を pin（example の `build.rs`） |
| `layout_digest` | statement 固有の 32-byte layout tag。全 descriptor で一意 |
| `dependency_digest` | 共有 AIR/gadget ソースと lockfile を pin |
| `context_digest` | application context。別 consumer と混同しない |
| `public_schema` / `witness_schema` | 名前・encoding・順序 |
| `shape` | rows、degree bits、width、public_count、max degree、constraint bound、quotient chunks、next-row columns |
| `limits` | witness/public/proof bytes、decode alloc 上限 |

`validate()` は identity、shape、schema、limits の整合を検査する。
`manifest()` は `RCP3AIR2` magic の canonical bytes を作り、`digest()` はその SHA-256。
`key()` は `(profile_id, profile_revision, air_id, air_revision, descriptor_digest)` を返す。

### 7.2 shape の実務的な制約

`engine::register`（`rustcrypto-ffi/src/plonky3/engine.rs`）は次を要求する。

- `committed_degree_bits = log2(trace_rows) + 1`
- symbolic constraint の最大 degree が `max_constraint_degree` と**厳密一致**
- `quotient_chunks = 2 * next_power_of_two(max(degree, air.max_constraint_degree))`
- `trace_rows >= 2 * (FRI_NUM_QUERIES + CHALLENGE_DEGREE * (1 + trace_next))`
- `constraint_count_bound` が実際の constraint 数以上
- public がすべて参照され、next-row 列の指定が一致
- periodic / preprocessed / boolean trace の禁止方針に適合

したがって degree を変更したら `quotient_chunks` も更新する。
cubic は degree 3 のため `quotient_chunks = 8`、Square は degree 2 のため `4` である。

### 7.3 registry と wire 検証

- Rust 側は `ApprovedAir` を実装した型を trusted に登録する。
  `application::prove` / `verify` / `validate_proof` は型引数で AIR を選ぶ。
- C ABI 側は consumer が固定 `(air_id, revision)` table を所有する
  （`examples/plonky3-external-air/src/ffi.rs`）。未知 identity は decode 前に拒否する。
- `resolve_descriptor` は invalid descriptor と duplicate identity を拒否する。
- verifier は expected public values を外部から受け取る。
  proof 同梱の digest を「承認済み」の根拠にしない。
- descriptor digest は AIR の意味（source / layout / dependency / context / schema / shape /
  limits）を pin する。回路を変更したら digest と revision を更新し、旧 digest を
  承認済みとして残さない。
- 既存 example の identity は次を使用済み:
  `1` Square、`3` DepositLike（rev 1/2）、`4` Spend（rev 1/2）。
  cubic は衝突を避けて `5` / revision `1` を新規に使用する（`2` は lib 内 test 専用）。

### 7.4 旧 proof の扱い

- 旧 Groth16 wire（`RCG16V1` 等）と現 application envelope
  （`RCP3PUB2` / `RCP3PRF2`, profile `0x5033_0003` / revision 1）は別形式である。
- 旧 proof を新 envelope として decode しない。新 proof を旧 verifier に渡さない。
- 旧 VK/PK/SRS/ceremony 成果物を新 profile に流用しない。
- 「旧 proof の検証成功」は履歴互換であって、新規発行・支出認可の根拠にしない。

---

## 8. entropy / hiding-FRI の差分

| 項目 | Groth16 | Plonky3 application profile |
|---|---|---|
| setup | SRS / ceremony、toxic waste の管理 | transparent（trusted setup 不要） |
| proof の乱数 | prover 乱数（方式依存） | `HidingFriPcs` + hiding Merkle MMCS の salt |
| entropy 源 | 実装依存 | `config_with_entropy` が OS CSPRNG（`SysRng`）を使用。失敗時 `RandomFailed` で fail closed |
| verifier | pairing 検証、決定的 | FRI 検証、決定的（verifier config は固定 seed だが prove には使わない） |
| 暗号仮定 | pairing / DLP 系 | hash collision resistance + FRI soundness |
| proof 互換性 | なし | 旧 proof と相互運用しない |

- prover の entropy 失敗時に固定 seed・時刻へ fallback しない。
- verify-only build は prover / keygen / 秘密 RNG root を含めない。
- `HidingFriPcs` は zero-knowledge 用の hiding を提供するが、それは
  「R1CS の ZK 性質をそのまま継承する」ことを意味しない。statement ごとに
  witness の漏えい面（trace 列、public schema、padding）をレビューする。
- FRI の parameter（`log_blowup`, `num_queries`, proof-of-work bits 等）は
  profile に pin されている。独自 parameter の proof を承認済みとして扱わない。

---

## 9. R1CS と AIR の非同一性（明示）

R1CS は「体上の制約 `A·z ∘ B·z = C·z` の連言」であり、AIR は
「trace 行列の行・列・隣接行に対する多項式制約」である。両者は次が異なる。

- witness の構造（単一ベクトル vs 行×列の trace）
- 制約の局所性（全体 vs 窓）
- selector / boundary / padding の扱い
- public input の束縛方法
- 健全性・完全性・zero-knowledge の証明（別々に示す必要がある）

したがって「R1CS の制約を AIR に変換した」と主張するだけでは不十分である。
statement ごとに、意味の保存・範囲・carry・selector canonicality・public binding を
テストで示す。**R1CS と AIR が形式的に同一であるとは主張しない。**

---

## 10. statement 別マッピング

| statement | 元の R1CS 意味 | 実装ファイル | public | private | 主要制約 | テスト |
|---|---|---|---|---|---|---|
| cubic `y = x^3 + x + 5` | `mul` ×2 + `add` ×2 + `equal` | `examples/plonky3-external-air/src/cubic.rs`（AIR id 5 / rev 1） | `output`（Field） | `input`（Field） | `x*x*x + x + 5 == output`、degree 3 | `cargo test --locked cubic --lib`, `cargo test --locked --test cubic_air` |
| range u128 | `range` / `bounded_sum` / 加算 | `examples/plonky3-external-air/src/deposit.rs`（`DepositLike`, AIR id 3 / rev 1） | context, amount（U128 = 8 limbs）, commitment, receipt | key/nonce/amount（各 8 limbs） | 16-bit limb range、zero/非zero、commitment/receipt 束縛 | `cargo test --locked deposit --lib` |
| Merkle32 | `merkle_root` 相当 + `equal` | `examples/plonky3-external-air/src/merkle_pair.rs` + `application_merkle` | shared root（Digest4） | leaf, 32 siblings, 32 directions / lane, dummy | level ごとの hash、direction boolean、dummy 空入力、depth 固定 | `cargo test --locked merkle --lib`（Spend 経由） |
| 2-in/2-out composite | 2 入力 + 2 出力 + fee の value conservation、nullifier 相当 tag | `examples/plonky3-external-air/src/spend.rs`（`Spend`, AIR id 4 / rev 1） | context, root, tags, output commitments, fee, recipient, expiry | 4 notes, paths, dummies | checked add ×3、distinct tags、commit/tag hash、Merkle32 | `cargo test --locked spend --lib` |
| u128 2-in/2-out composite (P1/H-FRI) | 2 Merkle32 membership + u128 range + value conservation を単一 AIR に統合 | `examples/plonky3-external-air/src/spend_u128.rs`（`SpendU128`, AIR id 6 / rev 1） | context, root（Digest4）, total_input（U128）, total_output（U128）, fee（U64） | 2 input notes（owner/rho/u128 amount）, 2 output u128, 2 × 32 siblings + directions | leaf/node domain separation、depth 32 shared root、direction boolean、u128 range ×7、checked add ×3、public binding | `cargo test --locked --test spend_u128`, `cargo test --locked spend_u128 --lib` |

補足:

- `deposit.rs` の amount は 8 limbs（128-bit）で、range は各 limb の 16-bit 分解で行う。
- `spend.rs` の amount は 4 limbs（64-bit）。2-in/2-out の合成と overflow/増額の
  負例は `spend::tests` にある。
- `deposit_v2.rs` / `spend_v2.rs` は revision 2 の変種であり、identity は
  `(3,2)` / `(4,2)`。rev 1 と混在させない。
- 既存の `Square`（`src/lib.rs`、AIR id 1）は最小パターン（degree 2,
  `quotient_chunks = 4`）であり、cubic（degree 3）の relabel 先としては
  proof shape が異なる。cubic の relabel 負例は同一 shape の別 descriptor で確認する。

### 10.1 実行コマンド（再現用）

```sh
cd examples/plonky3-external-air

# cubic の unit test（module path が cubic::tests::...）
cargo test --locked cubic --lib

# cubic の公開 API end-to-end test
cargo test --locked --test cubic_air

# 既存 statement の回帰（参考）
cargo test --locked deposit --lib
cargo test --locked spend --lib
cargo test --locked merkle --lib

# descriptor provenance / profile identity
cargo test --locked --test descriptor_provenance

# H-FRI hash-bearing composite（2x2 / u128 range / PRF 非公開）
cargo test --locked --test hash_bearing_composite

# P1/H-FRI: 単一 AIR の u128 2-in/2-out composite
cargo test --locked --test spend_u128
cargo test --locked spend_u128 --lib
```

- 上記は `--locked` を付け、committed `Cargo.lock` を尊重する。
- ネットワーク不要（依存はローカル registry / path dependency）。
- 長い benchmark suite はこの移行の完了条件に含めない。

### 10.2 cubic の実装要点

- `AirDescriptor`: `public_count = 1`, `trace_width = 1`, `trace_rows = 128`,
  `max_constraint_degree = 3`, `constraint_count_bound = 1`, `quotient_chunks = 8`。
- witness は 8-byte little-endian field encoding（`u64`）。
  `prove` 前に `validate_witness` が canonical 性を検査する。
- trace は全 128 行を `Val::new(x)` で埋める。制約は各行で
  `x*x*x + x + 5 == output`。
- unit test:
  - 3 → 35 の prove/verify
  - wrong public（0, 34, 36）の reject
  - witness tamper（x=4）、長さ不正、非 canonical の reject
  - 任意行の trace 改変 reject
  - descriptor の一意性・shape・digest 非衝突
- integration test:
  - `encode_public_values` → `prove` → `validate_proof` → `verify`
  - wrong public / wrong witness / malformed / non-canonical の reject
  - 同一 shape の別 identity への relabel が `VerificationFailed` になること
    （transcript が descriptor digest に束縛されるため）

### 10.3 H-FRI: Goldilocks hash-bearing example status

H-FRI workstream は BLS HP-5 を待たず、承認済み HP-4/Goldilocks scope で
external AIR 移行例の利用可能 capability を固定する。library の AIR/gadget は
変更せず、consumer/example のみで検証する。

**利用可能（example で end-to-end 検証）**

- 2-path Merkle32 membership と 2-in/2-out value conservation:
  `Spend`（rev 1）/`SpendV2`（rev 2）。shared public root、tag distinctness、
  output commitment、fee を公開値へ束縛する。
- u128 amount range: `DepositLike`（rev 1）/`DepositV2`（rev 2）。amount は
  8 × 16-bit limb として AIR の range 制約で拘束する。
- 単一 AIR の u128 2-in/2-out composite: `SpendU128`（AIR id 6 / rev 1、§10.4）。
  2 本の depth-32 Merkle path、shared root、u128 range、checked conservation を
  1 つの proof で束縛する。
- public root/digest binding と negative test: 誤った root / tag / fee / amount、
  proof tamper を reject する。

**未提供・制約（実装していない）**

- u64 statement の `Spend`/`SpendV2` と u128 statement の `SpendU128` は別 AIR で
  あり、既存 identity を変更しない。§10.4 は u128 composite の gap を埋めるが、
  P2 Pasta/Zakura 側の同等 composite 完了を主張しない。
- PRF は **unsupported / unapproved**。旧実装時点では H3 未実装のため、
  既存 descriptor に PRF field/symbol はない。新規 profile/descriptor で実装する。example の tag /
  commitment は domain-separated hash 出力であり PRF ではない。
  key derivation や nullifier PRF に流用してはならない。
- Groth16 interop は提供しない。旧 Groth16 proof/VK/PK と新 application
  envelope の相互変換・silent fallback はない（§0、§7.4）。

**Pasta / Zakura**

Pasta/Zakura 側の既存 gadget/registry test は Merkle/range/value conservation を
負例込みで確認している（`rustcrypto-ffi/src/zakura/gadget_circuits.rs` の
`arbitrary_merkle_accepts_depth_three`、
`arbitrary_merkle_rejects_wrong_root_depth_and_direction`、
`note_commitment_accepts_honest_opening`、`nullifier_accepts_honest_witness`、
`rustcrypto-ffi/src/zakura/registry.rs` の `range_u64_roundtrip` /
`value_conservation_roundtrip`、`rustcrypto-ffi/tests/zakura_application.rs` の
`deposit_spend_withdraw_fixture`）。さらに standalone の
`examples/zakura-external-circuit/` は `y = x^2` を compile-time
`ApprovedCircuit` で登録し、`prepare_external` / `prove_external` /
`registry::verify` の往復と負例を公開 API だけで確認する（PRF なし）。
ただしこれは Merkle32 + u128 2-in/2-out の hash-bearing composite ではなく、
P2 の hash-bearing composite 実装完了を主張しない。

**Test**

- 新規: `examples/plonky3-external-air/tests/hash_bearing_composite.rs`
  - `spend_v2_two_memberships_and_value_conservation_reject_wrong_publics`
  - `deposit_u128_range_rejects_wrong_and_inflated_amounts`
  - `example_descriptors_expose_no_prf_capability`
- 実行: `cd examples/plonky3-external-air && cargo test --locked --test hash_bearing_composite`

**NOT MEASURED**

この subsection は performance / security / audit の結果ではない。proof bytes、
prove/verify 時間（p50/p95）、browser/WASM/ICP、第三者監査、security proof、
production 採用は **NOT MEASURED / NOT CLAIMED**。数値を捏造しない。

### 10.4 P1/H-FRI: 単一 AIR の u128 2-in/2-out composite

- 実装: `examples/plonky3-external-air/src/spend_u128.rs`
  （`SpendU128`, AIR id 6 / rev 1）。consumer example であり、library の AIR
  API は変更しない。
- public statement: `context`（Field）、`root`（Digest4）、`total_input`
  （U128 = 8 × 16-bit limb）、`total_output`（U128）、`fee`（U64 = 4 limb）。
- witness: `input_0/1_owner` / `input_0/1_rho`、`input_0/1_amount`（U128）、
  `output_0/1_amount`（U128）、`path0/1_00..31`（Digest4）、
  `path0/1_directions`（Bytes32、32 level 分）。2 本の path は独立で、
  同じ public root を共有する。
- conservation: `in0 + in1 = total_input`、`out0 + out1 = total_output`、
  `total_output + fee = total_input`。各加算は 8-limb checked add で、
  先頭・最終 carry を 0 に固定する。
- 制約:
  - leaf は `sponge(0x1020, context || owner || rho || 4 × 32-bit amount limb)`
    で計算し、path の最初の node に束縛する。node は既存
    `SpongeLayout::merkle()` を使い、leaf/node の domain を分離する。
  - 32 level を leaf→root 順に圧縮し、direction は witness 値だが AIR 内で
    boolean 拘束する。両 lane の terminal digest を同じ public root に束縛する。
  - 7 個の amount group（in0/in1/out0/out1/total_input/total_output/fee）を
    8 × 16-bit limb の range row で拘束する。
  - row 0 で input note の amount、public total/fee を amount column に束縛し、
    private amount/note/leaf は transition copy で全行に固定する。
- test:
  - `cargo test --locked --test spend_u128` — honest prove/verify、wrong
    root/total/fee/context、overflow/underflow、direction=2（witness と AIR）、
    両 path の sibling/direction 改変、tampered proof、descriptor schema pin の
    7 件。
  - `cargo test --locked spend_u128 --lib` — descriptor pin、honest trace +
    direction tamper、overflow の 3 件。
- **NOT MEASURED**: proof bytes、prove/verify の p50/p95、WASM/ICP、
  第三者監査、security proof、production 採用は未測定・未主張。完全な
  4-note note-commitment layout ではなく、要求された最小の 2-path Merkle32 +
  u128 conservation composite である。

---

## 11. 移行手順（チェックリスト）

1. **意味の凍結**: 旧回路の public/private の意味・順序・範囲を文書化する。
2. **field 方針の決定**: 体意味か整数意味かを op ごとに分類する。
   整数は limb/carry、体は Goldilocks の式へ移す。
3. **limb schema の決定**: limb 幅（16-bit）、limb 数、endianness、canonical 性、
   overflow 方針を固定する。
4. **trace 設計**: 列、行数、selector、boundary、padding、next-row 参照を決める。
5. **descriptor 作成**: `air_id` / `air_revision` を既存 registry と衝突しない値にし、
   `layout_digest` を一意な 32-byte にする。schema と shape を validate する。
6. **ProverAir 実装**: witness decode、trace 構築、fixture を実装する。
   verify-only では prover をコンパイルしない。
7. **制約テスト**: honest trace の通過、各行・各列の tamper、range/carry、
   selector canonicality、padding、public binding を個別に確認する。
8. **公開 API テスト**: `encode_public_values` / `prove` / `validate_proof` / `verify` を
   使った end-to-end、負例、relabel を確認する。
9. **descriptor pin**: source/dependency/layout digest、profile identity、
   `AirShape`、limits を固定し、承認済み registry に登録する。
10. **文書化**: statement、field 仮定、limb schema、制約、テストコマンド、
    未測定項目、監査状態を記録する。

---

## 12. 非目標（anti-goals）

- **汎用 R1CS → AIR converter を作らない。** 回路ごとの意味・range・selector・
  public binding は自動変換できない。本移行は statement ごとの再実装である。
- **Groth16 の PCS だけを FRI/IPA に差し替えない。** 証明系・transcript・
  setup・security assumption が異なる。
- **BN254 Poseidon のパラメータを再利用しない。** hash は profile の
  Poseidon2 と #123 の field/hash 契約に従う。
- **旧 VK/PK/SRS/ceremony を流用しない。**
- **旧 proof を新 proof として受理しない。** wire 変換・再帰ラップ・
  silent fallback を設けない。
- **整数検査を体の reduction で代替しない。**
- **性能を理由に range/carry/selector 制約を削らない。**
- **監査・security proof を自己承認しない。**

---

## 13. NOT MEASURED / 未検証

以下は本移行の成果物に含まれない。数値を捏造しない。

| 項目 | 状態 |
|---|---|
| cubic / range u128 / Merkle32 / 2x2 の proof bytes | NOT MEASURED |
| 各 statement の prove/verify 時間（p50/p95、cold/warm） | NOT MEASURED |
| browser（実 Chromium Worker）/ WASM / ICP の性能 | NOT MEASURED |
| 本番環境の memory / CPU / proof size 上限との比較 | NOT MEASURED |
| R1CS と AIR の形式的等価性の証明 | NOT CLAIMED |
| AIR の第三者暗号監査 | NOT PERFORMED |
| 旧 Groth16 との cross-profile 相互運用 | 意図的に非対応 |
| 実資産の note/root/nullifier 移行 | consumer の別責務 |

測定を行う場合は、branch rule の measurement schema（commit、Cargo.lock hash、
toolchain、target、features、fixture/digest、runs>=20、p50/p95、bytes 等）に従い、
不正 proof を成功サンプルに含めないこと。

---

## 14. 参考

- `rustcrypto-ffi/src/groth16_circuit.rs` — `RCCIRB1` IR、op、slot、digest
- `rustcrypto-ffi/src/plonky3/descriptor.rs` — `AirDescriptor`、schema、shape、manifest
- `rustcrypto-ffi/src/plonky3/application.rs` — `ApprovedAir` / `ProverAir` / public API
- `rustcrypto-ffi/src/plonky3/engine.rs` — registration、shape/degree 検査
- `rustcrypto-ffi/src/plonky3/application_uint.rs` — limb、range、carry、select
- `rustcrypto-ffi/src/plonky3/application_hash.rs` — sponge / Merkle compress
- `examples/plonky3-external-air/src/lib.rs` — 最小 Square AIR
- `examples/plonky3-external-air/src/cubic.rs` — 本移行の cubic 実装
- `examples/plonky3-external-air/src/deposit.rs` — range u128 / commitment
- `examples/plonky3-external-air/src/merkle_pair.rs` — depth-32 Merkle
- `examples/plonky3-external-air/src/spend.rs` — 2-in/2-out composite
- `examples/plonky3-external-air/src/spend_u128.rs` — P1/H-FRI u128 2-in/2-out composite
- `docs/engineering/groth16-to-plonky3-performance.md` — H2 性能比較測定
- `.agent/rules/branch/119-security-設計実装-groth16bn254-の廃止と-bls12-381-互換-profilefri-移行設計.mdc` — G3 要件
