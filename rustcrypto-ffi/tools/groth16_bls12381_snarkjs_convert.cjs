#!/usr/bin/env node
// Converts snarkjs Groth16/BLS12-381 verification_key.json / proof.json /
// public.json into a flat decimal-free hex interchange file.
//
// This is a test-vector generator only. It does not perform any cryptography.
const fs = require("fs");

function hexFixed(decimal, size) {
  let value = BigInt(decimal);
  if (value < 0n) {
    throw new Error("negative coordinate");
  }
  const bytes = Buffer.alloc(size);
  for (let i = size - 1; i >= 0; i -= 1) {
    bytes[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  if (value !== 0n) {
    throw new Error(`coordinate does not fit in ${size} bytes`);
  }
  return bytes.toString("hex");
}

function g1(point) {
  if (point.length !== 3 || BigInt(point[2]) !== 1n) {
    throw new Error("expected affine G1 point with z=1");
  }
  return `${hexFixed(point[0], 48)},${hexFixed(point[1], 48)}`;
}

function g2(point) {
  if (point.length !== 3 || BigInt(point[2][0]) !== 1n || BigInt(point[2][1]) !== 0n) {
    throw new Error("expected affine G2 point with z=1+0i");
  }
  return [
    hexFixed(point[0][0], 48),
    hexFixed(point[0][1], 48),
    hexFixed(point[1][0], 48),
    hexFixed(point[1][1], 48),
  ].join(",");
}

const [, , vkPath, proofPath, publicPath] = process.argv;
if (!vkPath || !proofPath || !publicPath) {
  console.error("usage: convert.cjs verification_key.json proof.json public.json");
  process.exit(2);
}
const vk = JSON.parse(fs.readFileSync(vkPath, "utf8"));
const proof = JSON.parse(fs.readFileSync(proofPath, "utf8"));
const publicSignals = JSON.parse(fs.readFileSync(publicPath, "utf8"));
if (vk.protocol !== "groth16" || vk.curve !== "bls12381") {
  throw new Error("expected groth16/bls12381");
}
if (vk.IC.length !== vk.nPublic + 1 || publicSignals.length !== vk.nPublic) {
  throw new Error("public signal count mismatch");
}
const lines = [
  "VK_ALPHA=" + g1(vk.vk_alpha_1),
  "VK_BETA=" + g2(vk.vk_beta_2),
  "VK_GAMMA=" + g2(vk.vk_gamma_2),
  "VK_DELTA=" + g2(vk.vk_delta_2),
  "IC_COUNT=" + String(vk.IC.length),
];
vk.IC.forEach((point, index) => lines.push(`IC_${index}=` + g1(point)));
lines.push("PROOF_A=" + g1(proof.pi_a));
lines.push("PROOF_B=" + g2(proof.pi_b));
lines.push("PROOF_C=" + g1(proof.pi_c));
publicSignals.forEach((value, index) => lines.push(`PUBLIC_${index}=` + hexFixed(value, 32)));
process.stdout.write(lines.join("\n") + "\n");
