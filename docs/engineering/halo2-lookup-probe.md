# Halo2 IPA Range Lookup 前提検証（R0）

branch 88 §9 R0 の成果物。目的は、`RangeLookupChip`（R1 以降）を実装する前に、この
リポジトリが vendoring している `halo2-axiom 0.5.3` の Lookup Argument が、
Trusted Setup 不要の **IPA / BN254 / Blake2b** プロファイルと `wasm32-wasip1` で
実際に動くことを、最小の正負 fixture で確認することにある。

この文書は性能改善や安全性の主張ではない。小規模な単一回路を複数回実行した結果で
あり、Range Lookup の採用可否・k 削減効果・ICP 費用は R1〜R5 の実測で判断する。

- 対象 branch rule: `88-性能最適化-halo2-ipaのicp検証コスト削減公開params事前生成poseidon2-chipの列行最適化.mdc` §9.1–9.3, §9.7, §9.8 R0
- 追加ファイル:
  - `rustcrypto-ffi/examples/halo2_lookup_probe.rs`
  - `ci/test_halo2_lookup_probe.sh`
  - この文書
- 既存の `src/*.rs`、`Cargo.toml`、fixture、他 example、他 docs は変更していない。

## 1. 結論

| 項目 | 結果 |
|---|---|
| `ConstraintSystem::lookup` + `lookup_table_column` + `complex_selector` | 動作する（IPA で keygen/prove/verify 成功） |
| `Layouter::assign_table` | 動作する。固定 table column に一度だけロードできる |
| 単純 selector を lookup 入力に使う | 使用不可。`complex_selector` が必須（upstream が panic する） |
| IPA / BN254 / Blake2b | KZG を使わずに lookup 付き回路を prove/verify できる |
| `wasm32-wasip1` | ビルド・Node 24 WASI 実行ともに成功。import は WASI preview1 のみ |
| `without_witnesses()` での keygen | 成功。witness 有無で VK バイト列が一致（witness-independent layout） |
| 範囲外 witness（`value = 4`） | MockProver が拒否。prover は proof bytes を生成するが verify が拒否 |
| lookup selector を無効化したテスト専用変種 | `value = 4` が MockProver と IPA verify の両方で受理され、lookup が拘束の実体であることを確認 |

upstream の Lookup Argument 自体に IPA / wasm 固有の非対応は見つからなかった。
ただし、この fork の公開 API 差分と、prover が範囲外 witness をエラーにしない点に
注意が必要（§7）。

## 2. 対象環境

- `halo2-axiom 0.5.3`（`rustcrypto-ffi/third_party/halo2-axiom-0.5.3`、`[patch.crates-io]`）
- BN254 `Fr` / `G1Affine`、IPA(BGH19)、Blake2b transcript
- native: Linux x86_64、`rustc 1.99.1`、`cargo 1.99.1`
- wasm: `wasm32-wasip1` release、Node `v24.22.1` の `node:wasi`（preview1）
- RNG: prove は fixture 専用の固定 seed `StdRng`。本番 prover の `OsRng` ではない

`k < 8` は §9.6 の strict Params artifact 配布対象外である。この R0 probe の
`k = 4/5` は native / WASI の API 検証専用で、ICP の strict mode で使う k ではない。

## 3. 回路構成

`rustcrypto-ffi/examples/halo2_lookup_probe.rs` の回路は次の最小構成。

```text
advice column        value
fixed table column   table = {0, 1, 2, 3}
complex selector     q_range
instance column      public value

lookup "range probe":  q_range * value  ∈  table
instance[0]         =  value            （constrain_instance による copy）
```

- `value` は秘密 witness。active row は 1 行だけ。
- `q_range` は active row のみ 1。それ以外の行は 0 なので、lookup 入力は `0` になる。
- table は `assign_table` で `{0,1,2,3}` を一度だけロードする。`TABLE.len()` より後ろの
  usable rows は layouter が row 0 の値（`0`）で埋める。したがって inactive row の
  `0` は table に含まれる。
- `SimpleFloorPlanner` を使い、table と advice は別列・固定 offset。witness の値で
  行数・列・selector 配置は変わらない。

## 4. 実測結果

### 4.1 レイアウトと k

| 項目 | 値 |
|---|---:|
| table size | 4 |
| `k`（使用値） | 5 |
| `n = 2^k` | 32 |
| blinding factors | 5 |
| usable rows (`n - (blinding + 1)`) | 26 |
| active rows | 1 |
| advice columns | 1 |
| CS fixed columns（selector 圧縮前） | 1 |
| selectors | 1 |
| instance columns | 1 |
| lookup arguments | 1 |
| gate degree（lookup 込み） | 5 |
| VK fixed commitments（table + selector） | 2 |

最小 k は `ConstraintSystem::blinding_factors()` から
`max(table_rows, active_rows) + blinding + 1 = 4 + 5 + 1 = 10` を満たす
最小値として `k = 4`（`n = 16`, usable rows 10）。`k = 4` で MockProver が
satisfied になることも確認した（`minimum_k_mock_satisfied: true`）。
本 probe は余裕をみて `k = 5` を使用している。16 行 table の場合、この probe の
`blinding = 5` を仮定すると同じ式で `16 + 5 + 1 = 22` から `k = 5` となるが、
16 行 table 自体は R0 では実行していない。実回路では advice の rotation が増えて
`blinding_factors` が変わり得るため、R1 で再計算する。

### 4.2 artifact サイズ

| 項目 | 値 |
|---|---:|
| VK | 138 B |
| PK | 11,462 B |
| proof（各 valid value） | 1,312 B |
| wasm（`halo2_lookup_probe.wasm`） | 3,455,917 B |

wasm の SHA-256 はこの実行で
`fad02b8785c544642ce1799a0e982e72bad0c95aea06ae79f8f43b6e54a2b5c0`。
toolchain 依存の値であり、release artifact として pin するものではない。

### 4.3 正負ケース

| ケース | MockProver | IPA prove/verify | 備考 |
|---|---|---|---|
| `value = 0` | satisfied | verify OK | proof 1,312 B |
| `value = 1` | satisfied | verify OK | proof 1,312 B |
| `value = 2` | satisfied | verify OK | proof 1,312 B |
| `value = 3` | satisfied | verify OK | proof 1,312 B |
| `value = 4`（table 外） | **reject** | prove は bytes を生成、**verify reject** | prover はエラーにしない |
| 誤った instance（`value = 2` の proof を `3` で verify） | — | **reject** | |
| 改変 proof（末尾 1 bit 反転） | — | **reject** | |
| selector 無効化変種 + `value = 4`（テスト専用） | **accept** | **verify OK** | lookup が拘束の実体であることを示す |

`value = 4` の proof は 1,312 B 生成され、verification で拒否された。つまり
「prove が成功したか」を健全性の判定に使ってはならない。MockProver と verify の
両方で拒否されることを確認する必要がある。

### 4.4 実行時間（参考、性能主張ではない）

| target | keygen | prove | verify |
|---|---:|---:|---:|
| native | 34–99 ms | 56–152 ms | 2.9–13.4 ms |
| wasm32-wasip1（Node WASI） | 177–558 ms | 204–297 ms | 14.9–21.7 ms |

同一ホストで数回実行した範囲であり、実行順・ホスト負荷で大きく変動した（native
keygen は 34–99 ms、wasm keygen は 177–558 ms を観測）。warmup・median・p95 は
取っていない。Range Lookup の費用や ICP instructions へ換算しない。

## 5. 確認した vendored API

実際にコンパイル・実行して確認した範囲。

### 5.1 `ConstraintSystem::lookup`

```rust
let table = meta.lookup_table_column();
let selector = meta.complex_selector();
meta.lookup("range probe", |cells| {
    let enabled = cells.query_selector(selector);
    let digit = cells.query_advice(value, Rotation::cur());
    vec![(enabled * digit, table)]
});
```

- `lookup` は `Vec<(Expression<F>, TableColumn)>` を受け取る。
- `lookup` の入力式に **simple selector を含めると panic** する。実装は
  `third_party/halo2-axiom-0.5.3/src/plonk/circuit.rs` の
  `panic!("expression containing simple selector supplied to lookup argument")`。
  そのため `complex_selector()` が必須。この probe は complex selector で成功した。
- `lookup_table_column()` は内部で `fixed_column()` を確保する。table は witness から
  ではなく固定値として `assign_table` で設定する。
- `ConstraintSystem::lookup_any`（table 側も式）は本 probe では使っていない。

### 5.2 `assign_table`

```rust
layouter.assign_table(|| "range table", |mut table| {
    for (offset, entry) in TABLE.iter().enumerate() {
        table.assign_cell(
            || format!("table row {offset}"),
            config.table,
            offset,
            || Value::known(Fr::from(*entry)),
        )?;
    }
    Ok(())
})?;
```

- table は row 0 から絶対 offset で割り当てる。`assign_table` は絶対行を使う。
- 同じ table column を二度 `assign_table` すると
  `Error::TableError(TableError::UsedColumn(..))` になる。table は 1 回だけロードする。
- 割り当てられていない行は、`fill_from_row` により **row 0 の値**で
  usable rows の末尾まで埋められる。この probe では row 0 が `0` なので、未使用行の
  lookup 入力 `0` と一致する。
- MockProver の lookup 検査は fill row（table の最終 usable row の値）に等しい入力を
  省略して集合包含を検査する。table の row 0 を `0` 以外にする場合は、inactive 行の
  入力も同じ fill 値へ写像する必要がある。

### 5.3 IPA

- `ParamsIPA::<G1Affine>::new(k)` は決定的な hash-to-curve で生成され、Trusted Setup を
  使わない。KZG は一切使っていない。
- `create_proof` / `verify_proof` は
  `IPACommitmentScheme<G1Affine>`, `ProverIPA`, `VerifierIPA`, `SingleStrategy` で
  lookup 付き回路に対して成功した。
- proof は Blake2b transcript（`Blake2bWrite` / `Blake2bRead`,
  `Challenge255<G1Affine>`）。

### 5.4 この fork の API 差分（RangeLookupChip 実装時に注意）

1. **`Region::enable_selector` は `pub(crate)`** であり、外部 circuit からは呼べない。
   公開されている `Selector::enable(region, offset) -> Result<(), Error>` を使う。
   既存の `poseidon2_halo2.rs` も `config.s_init.enable(region, base)?` の形で使っている。
2. `Circuit` は default feature `circuit-params` により `type Params = ();` の定義が
   必要。この probe も定義している。
3. この fork の `Region::assign_advice` は annotation を取らず、`Result` ではなく
   `AssignedCell<&Assigned<F>, F>` を返す。keygen 時は `Value::unknown()` のまま
   `AssignedCell` が返る。
4. complex selector は keygen 時に fixed column として実体化される。この probe の
   VK は fixed commitment を 2 個（table と selector）持つ。selector の有効行を
   変えると VK が変わるため、テスト専用の selector 無効化変種は別 keygen が必要。

## 6. wasm32-wasip1

`ci/test_halo2_lookup_probe.sh` は native と wasm を release ビルドし、wasm を
Node 24 の WASI preview1 で実行する。wasm-bindgen も network も使わない。

実測した import（7 個、すべて `wasi_snapshot_preview1`）:

```text
random_get
environ_get
environ_sizes_get
clock_time_get
fd_write
proc_exit
sched_yield
```

- `env` / `js` import はない。
- shared memory（atomics / threads）フラグはない。
- `random_get` は import されるが、呼び出しは 2 回。std の `HashMap`（SipHash 鍵の
  初期化）による既知の非暗号用途で、prove の乱数ではない。prove の RNG は
  固定 seed の `StdRng` であり、`ParamsIPA::new` も OS entropy を使わない。
  CI は呼び出し回数の上限（既定 4）を検査し、超過時は失敗する。
- `clock_time_get` は `Instant`、`fd_write`/`proc_exit` は WASI command、
  `sched_yield` は std 由来。いずれも WASI preview1 の範囲。

「verification だけなら random_get 0 回」をこの probe 単体で分離はしていない。
proof 生成時の `HashMap` が原因であり、zero-entropy の verify-only 経路を厳密に
主張するには別途 verify-only fixture を用意する必要がある（R4 以降の課題）。

native では `halo2-axiom` の `multicore` feature が有効、`wasm32-wasip1` では
vendored patch により無効である。つまり native は lookup prover の並列経路、
wasm は単一スレッド経路を通る。両方で同じ VK/PK/proof サイズとすべての正負結果が
得られた。

## 7. RangeLookupChip（R1）への含意

- **table と selector はそのまま使える。** `lookup` + `lookup_table_column` +
  `complex_selector` + `assign_table` の組み合わせは IPA と wasm で動作した。
  KZG への切り替えや独自 Lookup Argument の追加は不要。
- **inactive 行の写像が重要。** lookup 引数は usable rows 全体を入力・table の両側で
  扱う。inactive 行の入力は table に存在する値（通常 `0`）へ写像する。table の
  未割当行は row 0 の値で埋まるため、table の先頭は `0` にする（§9.3 の要件とも一致）。
- **最小 k の式。** この回路形状では
  `2^k >= max(table_rows, active_rows) + blinding_factors + 1`。
  `blinding_factors` は advice の query rotation から決まり、この probe では 5。
  table 行数だけで k を決めない。16 行 table でも他が小さければ k=5 の可能性があるが、
  実回路の行数・rotation・gate degree を含めて R1 で確定する。
- **`assign_table` は共有・1 回。** 同じ幅の複数 range 呼び出しで table を共有する場合も、
  `assign_table` は table column ごとに 1 回だけ行う。2 回目はエラーになる。
- **selector は VK の一部。** complex selector は fixed column として VK に含まれる。
  active 行の配置を変えると VK/PK が変わるため、variant ごとに keygen と revision が
  必要。テスト専用変種を production の VK と混同しない。
- **prover は範囲外 witness を拒否しない。** `value = 4` でも proof bytes を生成し、
  verify で初めて落ちる。Range chip の witness generator が事前検査で `Error` を返す
  ことは防御的に有用だが、健全性の根拠にしてはならない。MockProver と実 proof verify の
  両方で負例を確認する。
- **`Region::enable_selector` は使えない。** `Selector::enable` を使う（§5.4）。
- **`constrain_instance` には equality が必要。** advice 列と instance 列の両方で
  `meta.enable_equality` を呼ぶ。この probe は instance への copy で value を公開して
  いる。
- **未検証範囲。** 複数 lookup、複数 table の共有、4-bit/8-bit の digit 列、
  12/16-bit table、大きい k、複合回路内での配置、ICP、Browser Worker、
  verify-only archive、Nim C ABI は R0 では検証していない。性能・安全性の主張は
  この文書の範囲外。

## 8. 再現手順

```bash
cd rustcrypto-ffi

cargo check --locked --example halo2_lookup_probe
cargo run --locked --release --example halo2_lookup_probe
cargo build --locked --release --example halo2_lookup_probe --target wasm32-wasip1

rustfmt --check --edition 2024 examples/halo2_lookup_probe.rs
cd ..
bash -n ci/test_halo2_lookup_probe.sh
bash ci/test_halo2_lookup_probe.sh /tmp/opencode/halo2-lookup-probe
```

CI スクリプトは artifact directory に次を書き出す。

- `native.json`: native の probe レポート
- `wasm.json`: `wasm32-wasip1` の probe レポート
- `wasm-imports.json`: import / shared memory / `random_get` 呼び出し回数
- `measurements.json`: native/wasm のレポートと wasm サイズ・SHA-256・wall time
- `environment.json`: uname、rustc/cargo/node の version、wasm サイズ・SHA-256、
  native/wasm の wall time

JSON の `accepted` / `invalid` / `wrong_instance_rejected` /
`tampered_proof_rejected` / `disabled_selector_control` がすべて期待値でなければ
スクリプトは失敗する。native と wasm で k・table・VK/PK サイズ・proof サイズが
一致することも検査する。

## 9. 非主張

- この probe は Range Lookup Chip の実装でも、u64/u128 range check の正しさの証明でもない。
- 性能改善（k 削減、prove/verify 時間、proof/PK サイズ、ICP instructions）は測定していない。
- 暗号学的安全性の評価・外部監査は行っていない。Lookup Argument は upstream の
  実装をそのまま使用しており、独自の暗号算術を追加していない。
- `k = 4/5` の結果を大きい k や実回路へ外挿しない。
- 単一実行の時間をベンチマークとして扱わない。
