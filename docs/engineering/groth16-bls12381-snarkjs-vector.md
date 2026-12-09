# Groth16/BLS12-381 外部実装ベクトル（snarkjs / Circom）

状態: **PASS（cross-implementation vector）**。ただし experimental profile の
検証用ベクトルであり、production の鍵・ceremony・監査を意味しない。

## 目的

RustCrypto wrapper の Groth16/BLS12-381 verifier が、**別実装**（snarkjs 0.7.6 +
Circom 2.2.3、`bls12381` prime）が生成した Groth16 proof を受理することを確認する。
自己生成した setup/proof の roundtrip だけでは、point encoding や public input
binding の相互運用性を確認できないため、独立実装のベクトルを固定する。

## 回路

```circom
pragma circom 2.0.0;
template Mul() {
    signal input a;   // private
    signal output b;  // public
    b <== a*a;
}
component main = Mul();
```

- private witness: `a = 3`
- public output: `b = 9`
- circuit digest: `SHA-256(mul.r1cs)` =
  `898ae6204829367b7c18450fcd835cca45ec777c6eb4154f917bde267fe82313`
  （RCCIRB1 の digest ではない。外部回路 identity を opaque に束縛するテスト用値）

## 生成コマンド（開発環境、固定 entropy はテスト専用）

```sh
mkdir -p /tmp/opencode/blsvec && cd /tmp/opencode/blsvec
cat > mul.circom <<'EOF'
pragma circom 2.0.0;
template Mul() {
    signal input a;
    signal output b;
    b <== a*a;
}
component main = Mul();
EOF
circom mul.circom --r1cs --wasm --sym -p bls12381 -o .
snarkjs powersoftau new bls12381 8 pot8_0000.ptau
snarkjs powersoftau contribute pot8_0000.ptau pot8_0001.ptau \
  --name=test -e="deterministic-test-entropy-1"
snarkjs powersoftau prepare phase2 pot8_0001.ptau pot8_final.ptau
snarkjs groth16 setup mul.r1cs pot8_final.ptau mul_0000.zkey
snarkjs zkey contribute mul_0000.zkey mul_final.zkey \
  --name=test -e="deterministic-test-entropy-2"
snarkjs zkey export verificationkey mul_final.zkey vk.json
echo '{"a":"3"}' > input.json
snarkjs groth16 fullprove input.json mul_js/mul.wasm mul_final.zkey proof.json public.json
snarkjs groth16 verify vk.json public.json proof.json   # => OK
```

## wrapper 形式への変換と検証

```sh
cd /application
node rustcrypto-ffi/tools/groth16_bls12381_snarkjs_convert.cjs \
  /tmp/opencode/blsvec/vk.json \
  /tmp/opencode/blsvec/proof.json \
  /tmp/opencode/blsvec/public.json \
  > /tmp/opencode/blsvec/interchange.txt

DIGEST="$(sha256sum /tmp/opencode/blsvec/mul.r1cs | awk '{print $1}')"
cd rustcrypto-ffi
cargo run --locked --release --no-default-features \
  --features groth16-bls12381 --example groth16_bls12381_external_vector -- \
  /tmp/opencode/blsvec/interchange.txt \
  ../tests/fixtures/groth16_bls12381_snarkjs_v1.hex "$DIGEST"
```

`groth16_bls12381_external_vector` は変換後に wrapper の verifier で検証し、
失敗時は fixture を書き出さず non-zero で終了する。

## 固定 fixture

- `tests/fixtures/groth16_bls12381_snarkjs_v1.hex`
  - `PROFILE=groth16-bls12381-external-snarkjs-circom`
  - `SOURCE=snarkjs-0.7.6+circom-2.2.3+bls12381`
  - `CIRCUIT_DIGEST=898ae...2313`
  - `VK` / `PROOF` / `INPUTS` は wrapper の `RCG16B1V` / `RCG16B1P` envelope
  - `PUBLIC=000...009`
- Rust: `groth16_bls12381::tests::verifies_independent_snarkjs_circom_vector`
- Nim: `tests/algorithm/test_groth16_bls12381.nim` の
  "verifies an independent snarkjs/circom BLS12-381 vector"

## 結果

- snarkjs 自身の `groth16 verify` = OK
- wrapper Rust verifier = `RUSTCRYPTO_OK`
- wrapper Nim verifier = `true`
- wrong public input (`10`) = verification failed

## 限界と非主張

- 単一の小回路（1 private / 1 public）の相互運用性のみ。複雑な回路、lookup、
  外部 Circom artifact 全体の互換性を主張しない。
- snarkjs の setup は開発用の固定 entropy であり、production ceremony ではない。
- 独立実装の **proof 受理** は、verifier の数学的正しさ・soundness・監査を
  意味しない。BLS12-381 の security margin、side-channel、PQ 耐性の評価ではない。
- fuzz、malformed 大規模入力、resource exhaustion、cross-profile の全面 gate は
  別途。既存の Rust/Nim negative tests と合わせて評価する。
- 監査 status は **NONE**。
