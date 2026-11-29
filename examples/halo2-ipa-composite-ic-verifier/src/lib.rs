//! Application-independent composite circuits for branch-88 ICP measurement.
//!
//! This crate is deliberately separate from `rustcrypto-ffi`. It registers
//! concrete circuit types with
//! [`rust_crypto_ffi::halo2_ipa_registry::ApprovedCircuit`] and builds a
//! verify-only canister that pins one V2 verifying key per circuit at compile
//! time.
//!
//! Six synthetic, application-independent circuits are provided:
//!
//! | type | circuit id | min `k` | rows | public instance |
//! |---|---:|---:|---:|---|
//! | [`U128Circuit`] | `0x10010` | 9 | 418 | `[a + b, cond ? a : b]` |
//! | [`TwoPathMerkleCircuit<32, false>`] | `0x10011` | 13 | 4,224 | `[root_a, root_b]` |
//! | [`TwoPathMerkleCircuit<32, true>`] | `0x10013` | 13 | 4,224 | `[root_a, root_b]` |
//! | [`SecretChainedHashCircuit`] | `0x10012` | 8 | 132 | `[h2, h1]` |
//! | [`RangeU128LookupCircuit<8>`] | `0x10014` | 9 | 55 | `[a + b, cond ? a : b]` |
//! | [`RangeU128LookupCircuit<4>`] | `0x10015` | 8 | 103 | `[a + b, cond ? a : b]` |
//!
//! None of them is an asset, note, nullifier or ledger statement. They only
//! exercise reusable gadgets (u128 range checks, boolean/conditional select,
//! equality/add) and the public Poseidon2 Halo2 chip. The two-path Merkle
//! circuits use `H(left, right)` and the domain-separated `H(domain, left,
//! right)` respectively so the two shapes can be compared on ICP.
//!
//! The two `RangeU128LookupCircuit` variants are the same logical statement as
//! [`U128Circuit`] (`[a + b, cond ? a : b]`) but replace the 128-bit
//! bit-decomposition range checks with the opt-in
//! [`RangeLookupChip`](rust_crypto_ffi::halo2_range_lookup::RangeLookupChip).
//! `W = 8` uses a 256-entry fixed table (min `k = 9`) and `W = 4` a 16-entry
//! table (min `k = 8`, the lower bound of the approved Params artifact set;
//! the rows/table alone would also fit `k = 7`). Their VKs/PKs are distinct
//! from the bit-decomposition circuit; no old key material is reused.
//!
//! # Canister request format
//!
//! The `canister` feature compiles six update methods, one per circuit:
//!
//! ```text
//! verify_u128
//! verify_merkle2
//! verify_merkle2_domain
//! verify_chained
//! verify_range_lookup8
//! verify_range_lookup4
//! ```
//!
//! plus eight k-scaling methods for the same two range-lookup circuit shapes:
//!
//! ```text
//! verify_range_lookup4_k10 / _k11 / _k12 / _k13
//! verify_range_lookup8_k10 / _k11 / _k12 / _k13
//! ```
//!
//! `verify_range_lookup4` pins `k = 8` (the circuit minimum) and
//! `verify_range_lookup8` pins `k = 9` (the circuit minimum); see
//! [`RANGE_LOOKUP4_K_SWEEP`] and [`RANGE_LOOKUP8_K_SWEEP`]. A k-scaling method
//! pins *both* the VK bytes and the `k` read from that VK's header: the caller
//! cannot request a different `k`, and a mis-built artifact whose header `k`
//! differs from the method name is rejected before the proof is copied. The
//! circuit id and circuit shape are identical across `k`; only Params/VK/PK
//! and the proof domain size differ.
//!
//! Every method accepts `v1 proof bytes || v1 instances bytes` and replies:
//!
//! ```text
//! i32 status LE | u64 verifier-instruction delta LE | u32 used wasm pages LE
//! ```
//!
//! No method accepts a VK, params, witness, or RNG. The proof/instances split
//! is derived from the validated proof envelope header, and every length is
//! bounded before `msg_arg_data_copy`.
//!
//! # Fixture generation
//!
//! Build this crate *without* the `canister` feature and run
//! `examples/generate_fixture.rs` to produce VK/PK/proof/instances/witness
//! files. The canister VKs are then supplied at build time through:
//!
//! ```text
//! HALO2_IPA_COMPOSITE_U128_VK
//! HALO2_IPA_COMPOSITE_MERKLE2_VK
//! HALO2_IPA_COMPOSITE_MERKLE2_DOMAIN_VK
//! HALO2_IPA_COMPOSITE_CHAINED_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K10_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K11_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K12_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K13_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K10_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K11_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K12_VK
//! HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K13_VK
//! ```

use core::ffi::c_int;

use halo2_axiom::circuit::{Cell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_axiom::halo2curves::bn256::Fr;
use halo2_axiom::plonk::{Circuit, Column, ConstraintSystem, Error, Instance};
use rust_crypto_ffi::halo2_ipa_registry::{ApprovedCircuit, CircuitProfile, decode_fr_be};
use rust_crypto_ffi::halo2_range_lookup::RangeLookupChip;
use rust_crypto_ffi::poseidon2_chip::{
    GadgetConfig, GadgetValue, Poseidon2U128ExampleCircuit, Poseidon2U128ExampleConfig,
};
use rust_crypto_ffi::poseidon2_halo2::{
    Poseidon2Chip, Poseidon2Halo2Config, Poseidon2Input, hash_circuit_rows, hash_output,
};
use rust_crypto_ffi::{RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH};

// ---------------------------------------------------------------------------
// Circuit ids and layout constants
// ---------------------------------------------------------------------------

/// `u128` range/select/equality composite circuit.
pub const U128_CIRCUIT_ID: u32 = 0x1_0010;
/// Two independent plain `H(left, right)` depth-32 Merkle paths.
pub const MERKLE2_CIRCUIT_ID: u32 = 0x1_0011;
/// One secret preimage chained hash (`h1`, `h2`).
pub const CHAINED_CIRCUIT_ID: u32 = 0x1_0012;
/// Two independent domain-separated `H(domain, left, right)` depth-32 paths.
pub const MERKLE2_DOMAIN_CIRCUIT_ID: u32 = 0x1_0013;
/// `u128` range/select/equality composite using an 8-bit range lookup table.
pub const RANGE_LOOKUP8_CIRCUIT_ID: u32 = 0x1_0014;
/// The same composite using a 4-bit range lookup table (comparison variant).
pub const RANGE_LOOKUP4_CIRCUIT_ID: u32 = 0x1_0015;

/// Circuit version shared by the synthetic measurement circuits.
pub const CIRCUIT_VERSION: u32 = 1;

/// Merkle depth used by both two-path circuits.
pub const MERKLE_DEPTH: usize = 32;

/// Domain tag committed inside the domain-separated Merkle variant.
pub const MERKLE_DOMAIN_TAG: u64 = 0x4252_3838_444f_4d31; // "BR88DOM1"

/// Rows assigned by the library `u128` example (last row is equality at 417).
pub const U128_ROWS: usize = 418;
/// Rows assigned by the two-path Merkle layout (`2 * 32 * 66`).
pub const TWO_PATH_MERKLE_ROWS: usize = 2 * MERKLE_DEPTH * 66;
/// Rows assigned by the chained-hash layout (`2 * 66`).
pub const CHAINED_ROWS: usize = 2 * 66;

/// Witness values for [`U128Circuit`] (`a`, `b`, `cond`).
pub const U128_WITNESS_VALUES: usize = 3;
/// Witness values for a two-path Merkle circuit.
///
/// `[leaf_a, leaf_b, siblings_a[0..32], siblings_b[0..32],
///   directions_a[0..32], directions_b[0..32]]`.
pub const MERKLE2_WITNESS_VALUES: usize = 2 + 2 * MERKLE_DEPTH + 2 * MERKLE_DEPTH;
/// Witness values for [`SecretChainedHashCircuit`] (preimage 3 + tail 2).
pub const CHAINED_WITNESS_VALUES: usize = 5;
/// Witness values for a [`RangeU128LookupCircuit`] (`a`, `b`, `cond`).
pub const RANGE_LOOKUP_WITNESS_VALUES: usize = 3;

/// `k` values measured for the `RangeU128LookupCircuit<4>` k-scaling sweep.
///
/// `8` is the circuit minimum and is pinned by `verify_range_lookup4`;
/// the other values have their own `verify_range_lookup4_k{10,11,12,13}`
/// methods. The circuit shape is identical at every `k`.
pub const RANGE_LOOKUP4_K_SWEEP: &[u32] = &[8, 10, 11, 12, 13];
/// `k` values measured for the `RangeU128LookupCircuit<8>` k-scaling sweep.
///
/// `9` is the circuit minimum and is pinned by `verify_range_lookup8`.
pub const RANGE_LOOKUP8_K_SWEEP: &[u32] = &[9, 10, 11, 12, 13];

const U128_INSTANCE_COLUMNS: &[usize] = &[2];
const MERKLE2_INSTANCE_COLUMNS: &[usize] = &[2];
const CHAINED_INSTANCE_COLUMNS: &[usize] = &[2];

/// `2^9 - 6 >= 418`.
const _: () = assert!(U128_ROWS + 6 <= (1usize << 9));
/// `2^13 - 6 >= 4224`.
const _: () = assert!(TWO_PATH_MERKLE_ROWS + 6 <= (1usize << 13));
/// `2^8 - 6 >= 132`.
const _: () = assert!(CHAINED_ROWS + 6 <= (1usize << 8));

/// Rows used by the two-path Merkle circuit at compile time.
pub fn two_path_merkle_rows() -> usize {
    2 * MERKLE_DEPTH * hash_circuit_rows(2)
}

// ---------------------------------------------------------------------------
// u128 composite (wraps the library example circuit)
// ---------------------------------------------------------------------------

/// `u128` range/select/equality composite with public `[a + b, cond ? a : b]`.
///
/// The inner circuit is the library
/// [`Poseidon2U128ExampleCircuit`], so keys and proofs are the same shape as
/// the native scaling benchmark. This newtype exists only because the registry
/// trait and the library type are both foreign to this crate (orphan rule).
#[derive(Clone, Debug)]
pub struct U128Circuit {
    inner: Poseidon2U128ExampleCircuit,
}

impl U128Circuit {
    /// Builds the circuit for secret `a`, `b`, and boolean `cond`.
    pub fn new(a: Fr, b: Fr, cond: Fr) -> Self {
        Self {
            inner: Poseidon2U128ExampleCircuit::new(a, b, cond),
        }
    }
}

impl Default for U128Circuit {
    fn default() -> Self {
        Self {
            inner: Poseidon2U128ExampleCircuit::default(),
        }
    }
}

impl Circuit<Fr> for U128Circuit {
    type Config = Poseidon2U128ExampleConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            inner: self.inner.without_witnesses(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        <Poseidon2U128ExampleCircuit as Circuit<Fr>>::configure(meta)
    }

    fn synthesize(&self, config: Self::Config, layouter: impl Layouter<Fr>) -> Result<(), Error> {
        self.inner.synthesize(config, layouter)
    }
}

impl ApprovedCircuit for U128Circuit {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            U128_CIRCUIT_ID,
            CIRCUIT_VERSION,
            9,
            15,
            U128_WITNESS_VALUES * 32,
            U128_INSTANCE_COLUMNS,
        )
        .with_bounds(64 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        if bytes.len() != U128_WITNESS_VALUES * 32 {
            return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
        }
        let a = decode_fr_be(&bytes[0..32])?;
        let b = decode_fr_be(&bytes[32..64])?;
        let cond = decode_fr_be(&bytes[64..96])?;
        Ok(Self::new(a, b, cond))
    }
}

/// Host-side public values for [`U128Circuit`]: `[a + b, cond ? a : b]`.
///
/// `cond` must be `0` or `1`; the circuit boolean-constrains it and rejects
/// anything else, so this helper returns `None` for other values.
pub fn u128_instance(a: Fr, b: Fr, cond: Fr) -> Option<[Fr; 2]> {
    let zero = Fr::from(0u64);
    let one = Fr::from(1u64);
    let selected = if cond == one {
        a
    } else if cond == zero {
        b
    } else {
        return None;
    };
    Some([a + b, selected])
}

// ---------------------------------------------------------------------------
// Range lookup composite (u128 statement, opt-in lookup range checks)
// ---------------------------------------------------------------------------

/// `u128` range/select/equality composite whose range checks use
/// [`RangeLookupChip`] instead of bit decomposition.
///
/// The logical statement is the same as [`U128Circuit`]: secret `a`, `b` are
/// `u128`, `sum = a + b` must not overflow `u128`, `cond` is boolean, and the
/// instance column is `[a + b, cond ? a : b]`.
///
/// Layout (`R = 128 / W + 1` rows per lookup; `base + R` is the next free row):
///
/// ```text
/// 0            .. R-1         range_check_u128(a)
/// R            .. 2R-1        range_check_u128(b)
/// 2R                          add(a, b)
/// 2R+1         .. 3R          range_check_u128(sum)
/// 3R+1                        boolean cond
/// 3R+2                        select(cond, a, b)
/// 3R+3                        equality(a, b)
/// ```
///
/// `W = 8` uses a 256-entry fixed table (55 rows, min `k = 9`); `W = 4` uses a
/// 16-entry table (103 rows, min `k = 8`). Only the two approved widths are
/// accepted by [`RangeLookupChip::configure`]. No raw digit is published: the
/// instance column only carries the range-checked sum and selection.
#[derive(Clone, Debug)]
pub struct RangeU128LookupCircuit<const W: usize> {
    a: Value<Fr>,
    b: Value<Fr>,
    cond: Value<Fr>,
}

impl<const W: usize> RangeU128LookupCircuit<W> {
    /// Builds the circuit for secret `a`, `b`, and boolean `cond`.
    pub fn new(a: Fr, b: Fr, cond: Fr) -> Self {
        Self {
            a: Value::known(a),
            b: Value::known(b),
            cond: Value::known(cond),
        }
    }

    /// Rows used by one `range_check_u128` call (digits plus final accumulator).
    pub const fn lookup_rows() -> usize {
        128 / W + 1
    }

    /// Row of the `add` gadget.
    pub const fn add_row() -> usize {
        2 * Self::lookup_rows()
    }

    /// Base row of the `sum` range check.
    pub const fn sum_range_base() -> usize {
        Self::add_row() + 1
    }

    /// Row of the boolean `cond` constraint.
    pub const fn cond_row() -> usize {
        Self::sum_range_base() + Self::lookup_rows()
    }

    /// Row of the conditional select.
    pub const fn select_row() -> usize {
        Self::cond_row() + 1
    }

    /// Row of the equality gadget.
    pub const fn equality_row() -> usize {
        Self::select_row() + 1
    }

    /// Total rows assigned by the layout.
    pub const fn rows() -> usize {
        Self::equality_row() + 1
    }
}

impl<const W: usize> Default for RangeU128LookupCircuit<W> {
    fn default() -> Self {
        Self {
            a: Value::unknown(),
            b: Value::unknown(),
            cond: Value::unknown(),
        }
    }
}

/// Configuration for [`RangeU128LookupCircuit`].
#[derive(Clone, Debug)]
pub struct RangeU128LookupConfig<const W: usize> {
    lookup: RangeLookupChip<W>,
    gadgets: GadgetConfig,
    instance: Column<Instance>,
}

impl<const W: usize> Circuit<Fr> for RangeU128LookupCircuit<W> {
    type Config = RangeU128LookupConfig<W>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let lookup = RangeLookupChip::<W>::new(RangeLookupChip::<W>::configure(meta));
        let gadgets = GadgetConfig::configure(meta);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        RangeU128LookupConfig {
            lookup,
            gadgets,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let lookup = &config.lookup;
        let gadgets = &config.gadgets;

        // One table per circuit, shared by every range call.
        lookup.load_table(&mut layouter)?;

        let (sum_cell, selected_cell) = layouter.assign_region(
            || "range lookup u128 composite",
            |mut region| {
                let a = gadgets.assign_value(&mut region, 0, self.a)?;
                let b = gadgets.assign_value(&mut region, 1, self.b)?;

                lookup.range_check_u128(&mut region, 0, a)?;
                lookup.range_check_u128(&mut region, Self::lookup_rows(), b)?;

                let sum = gadgets.add(&mut region, Self::add_row(), a, b)?;
                // `a, b < 2^128` and `p > 2^254`, so a successful field add is
                // an integer add; the range check on `sum` rejects overflow.
                lookup.range_check_u128(&mut region, Self::sum_range_base(), sum)?;

                let cond = gadgets.assign_boolean(&mut region, Self::cond_row(), self.cond)?;
                let selected = gadgets.select(&mut region, Self::select_row(), cond, a, b)?;

                // Exercise the equality gadget; the bit is constrained but not
                // published.
                gadgets.is_equal(&mut region, Self::equality_row(), a, b)?;

                Ok((sum.cell, selected.cell))
            },
        )?;

        layouter.constrain_instance(sum_cell, config.instance, 0);
        layouter.constrain_instance(selected_cell, config.instance, 1);
        Ok(())
    }
}

impl ApprovedCircuit for RangeU128LookupCircuit<8> {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            RANGE_LOOKUP8_CIRCUIT_ID,
            CIRCUIT_VERSION,
            9,
            15,
            RANGE_LOOKUP_WITNESS_VALUES * 32,
            U128_INSTANCE_COLUMNS,
        )
        .with_bounds(256 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        decode_range_lookup_witness(bytes)
    }
}

impl ApprovedCircuit for RangeU128LookupCircuit<4> {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            RANGE_LOOKUP4_CIRCUIT_ID,
            CIRCUIT_VERSION,
            8,
            15,
            RANGE_LOOKUP_WITNESS_VALUES * 32,
            U128_INSTANCE_COLUMNS,
        )
        .with_bounds(256 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        decode_range_lookup_witness(bytes)
    }
}

fn decode_range_lookup_witness<const W: usize>(
    bytes: &[u8],
) -> Result<RangeU128LookupCircuit<W>, c_int> {
    if bytes.len() != RANGE_LOOKUP_WITNESS_VALUES * 32 {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let a = decode_fr_be(&bytes[0..32])?;
    let b = decode_fr_be(&bytes[32..64])?;
    let cond = decode_fr_be(&bytes[64..96])?;
    Ok(RangeU128LookupCircuit::new(a, b, cond))
}

/// Rows assigned by the 8-bit lookup variant at compile time.
pub const RANGE_LOOKUP8_ROWS: usize = RangeU128LookupCircuit::<8>::rows();
/// Rows assigned by the 4-bit lookup variant at compile time.
pub const RANGE_LOOKUP4_ROWS: usize = RangeU128LookupCircuit::<4>::rows();

/// `2^9 - 6 >= 55`, but a 256-row table also needs `2^k >= 256 + blinding + 1`.
const _: () = assert!(RangeU128LookupCircuit::<8>::rows() == 55);
/// `2^8 - 6 >= 103`.
const _: () = assert!(RangeU128LookupCircuit::<4>::rows() == 103);

// ---------------------------------------------------------------------------
// Two depth-32 binary Merkle paths
// ---------------------------------------------------------------------------

/// Two independent depth-32 binary Merkle paths in one circuit.
///
/// `DOMAIN == false` hashes `H(left, right)`; `DOMAIN == true` hashes
/// `H(domain_tag, left, right)`. Both use one Poseidon2 permutation per level
/// (arity 2 and arity 3 both cost 66 rows), so the layout is 4,224 rows.
///
/// Path A uses hash/gadget base `0`; path B uses
/// `DEPTH * hash_circuit_rows(2)` for both, so no two assignments collide and
/// the layout is witness-independent.
#[derive(Clone, Debug)]
pub struct TwoPathMerkleCircuit<const DEPTH: usize, const DOMAIN: bool> {
    leaves: [Value<Fr>; 2],
    siblings: [[Value<Fr>; DEPTH]; 2],
    directions: [[Value<Fr>; DEPTH]; 2],
}

impl<const DEPTH: usize, const DOMAIN: bool> TwoPathMerkleCircuit<DEPTH, DOMAIN> {
    /// Builds the circuit for two known paths.
    pub fn new(leaves: [Fr; 2], siblings: [[Fr; DEPTH]; 2], directions: [[Fr; DEPTH]; 2]) -> Self {
        Self {
            leaves: leaves.map(Value::known),
            siblings: siblings.map(|path| path.map(Value::known)),
            directions: directions.map(|path| path.map(Value::known)),
        }
    }
}

impl<const DEPTH: usize, const DOMAIN: bool> Default for TwoPathMerkleCircuit<DEPTH, DOMAIN> {
    fn default() -> Self {
        Self {
            leaves: [Value::unknown(); 2],
            siblings: [[Value::unknown(); DEPTH]; 2],
            directions: [[Value::unknown(); DEPTH]; 2],
        }
    }
}

#[derive(Clone, Debug)]
pub struct TwoPathConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

fn domain_value() -> Value<Fr> {
    Value::known(Fr::from(MERKLE_DOMAIN_TAG))
}

fn hash_merkle_pair<const DOMAIN: bool>(left: Value<Fr>, right: Value<Fr>) -> Value<Fr> {
    left.zip(right).map(|(left, right)| {
        if DOMAIN {
            hash_output(&[Fr::from(MERKLE_DOMAIN_TAG), left, right])
        } else {
            hash_output(&[left, right])
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn assign_merkle_path<const DEPTH: usize, const DOMAIN: bool>(
    region: &mut Region<'_, Fr>,
    chip: &Poseidon2Chip,
    gadgets: &GadgetConfig,
    hash_base: usize,
    gadget_base: usize,
    leaf: Value<Fr>,
    siblings: &[Value<Fr>; DEPTH],
    directions: &[Value<Fr>; DEPTH],
) -> Result<Cell, Error> {
    // The leaf is placed after the per-level gadget rows, exactly like the
    // library Merkle circuit.
    let mut current = gadgets.assign_value(region, gadget_base + 4 * DEPTH, leaf)?;

    for level in 0..DEPTH {
        let row = gadget_base + 4 * level;
        let sibling = gadgets.assign_value(region, row + 3, siblings[level])?;
        let direction = gadgets.assign_boolean(region, row, directions[level])?;
        let left = gadgets.select(region, row + 1, direction, sibling, current)?;
        let right = gadgets.select(region, row + 2, direction, current, sibling)?;

        let base = hash_base + level * hash_circuit_rows(2);
        let digest = if DOMAIN {
            let domain = gadgets.assign_value(region, row, domain_value())?;
            chip.hash(
                region,
                base,
                &[
                    Poseidon2Input {
                        cell: domain.cell,
                        value: domain.value,
                    },
                    Poseidon2Input {
                        cell: left.cell,
                        value: left.value,
                    },
                    Poseidon2Input {
                        cell: right.cell,
                        value: right.value,
                    },
                ],
            )?
        } else {
            chip.hash(
                region,
                base,
                &[
                    Poseidon2Input {
                        cell: left.cell,
                        value: left.value,
                    },
                    Poseidon2Input {
                        cell: right.cell,
                        value: right.value,
                    },
                ],
            )?
        };

        // This is the witness value of the chip's own constrained output cell,
        // not a shortcut around the gate.
        current = GadgetValue {
            cell: digest[0],
            value: hash_merkle_pair::<DOMAIN>(left.value, right.value),
        };
    }

    Ok(current.cell)
}

impl<const DEPTH: usize, const DOMAIN: bool> Circuit<Fr> for TwoPathMerkleCircuit<DEPTH, DOMAIN> {
    type Config = TwoPathConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2Chip::configure(meta);
        let gadgets = GadgetConfig::configure(meta);
        TwoPathConfig { poseidon2, gadgets }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let leaves = self.leaves;
        let siblings = self.siblings;
        let directions = self.directions;

        let (root_a, root_b) = layouter.assign_region(
            || "two-path poseidon2 merkle",
            |mut region| {
                let span = DEPTH * hash_circuit_rows(2);
                let root_a = assign_merkle_path::<DEPTH, DOMAIN>(
                    &mut region,
                    &chip,
                    gadgets,
                    0,
                    0,
                    leaves[0],
                    &siblings[0],
                    &directions[0],
                )?;
                let root_b = assign_merkle_path::<DEPTH, DOMAIN>(
                    &mut region,
                    &chip,
                    gadgets,
                    span,
                    span,
                    leaves[1],
                    &siblings[1],
                    &directions[1],
                )?;
                Ok((root_a, root_b))
            },
        )?;

        layouter.constrain_instance(root_a, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(root_b, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

impl ApprovedCircuit for TwoPathMerkleCircuit<MERKLE_DEPTH, false> {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            MERKLE2_CIRCUIT_ID,
            CIRCUIT_VERSION,
            13,
            15,
            MERKLE2_WITNESS_VALUES * 32,
            MERKLE2_INSTANCE_COLUMNS,
        )
        .with_bounds(64 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        decode_two_path_witness(bytes)
    }
}

impl ApprovedCircuit for TwoPathMerkleCircuit<MERKLE_DEPTH, true> {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            MERKLE2_DOMAIN_CIRCUIT_ID,
            CIRCUIT_VERSION,
            13,
            15,
            MERKLE2_WITNESS_VALUES * 32,
            MERKLE2_INSTANCE_COLUMNS,
        )
        .with_bounds(64 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        decode_two_path_witness(bytes)
    }
}

fn decode_two_path_witness<const DOMAIN: bool>(
    bytes: &[u8],
) -> Result<TwoPathMerkleCircuit<MERKLE_DEPTH, DOMAIN>, c_int> {
    if bytes.len() != MERKLE2_WITNESS_VALUES * 32 {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    let mut values = [Fr::from(0u64); MERKLE2_WITNESS_VALUES];
    for (index, chunk) in bytes.chunks_exact(32).enumerate() {
        values[index] = decode_fr_be(chunk)?;
    }
    let leaves = [values[0], values[1]];
    let mut offset = 2;
    let mut siblings = [[Fr::from(0u64); MERKLE_DEPTH]; 2];
    for path in 0..2 {
        siblings[path].copy_from_slice(&values[offset..offset + MERKLE_DEPTH]);
        offset += MERKLE_DEPTH;
    }
    let mut directions = [[Fr::from(0u64); MERKLE_DEPTH]; 2];
    for path in 0..2 {
        directions[path].copy_from_slice(&values[offset..offset + MERKLE_DEPTH]);
        offset += MERKLE_DEPTH;
    }
    Ok(TwoPathMerkleCircuit::new(leaves, siblings, directions))
}

/// Host-side roots for both two-path Merkle variants.
///
/// `domain == None` uses `H(left, right)`; `Some(tag)` uses
/// `H(tag, left, right)`. Returns `None` for non-boolean direction values so
/// fixture generation fails loudly instead of producing an unprovable witness.
pub fn two_path_merkle_roots<const DEPTH: usize>(
    leaves: [Fr; 2],
    siblings: &[[Fr; DEPTH]; 2],
    directions: &[[Fr; DEPTH]; 2],
    domain: Option<Fr>,
) -> Option<[Fr; 2]> {
    let zero = Fr::from(0u64);
    let one = Fr::from(1u64);
    let mut roots = [Fr::from(0u64); 2];
    for path in 0..2 {
        let mut current = leaves[path];
        for level in 0..DEPTH {
            let sibling = siblings[path][level];
            let direction = directions[path][level];
            let (left, right) = if direction == zero {
                (current, sibling)
            } else if direction == one {
                (sibling, current)
            } else {
                return None;
            };
            current = match domain {
                Some(tag) => hash_output(&[tag, left, right]),
                None => hash_output(&[left, right]),
            };
        }
        roots[path] = current;
    }
    Some(roots)
}

// ---------------------------------------------------------------------------
// Secret chained hash
// ---------------------------------------------------------------------------

/// `h1 = Poseidon2(preimage)`, `h2 = Poseidon2(h1 || tail)` with private inputs.
///
/// The instance column is `[h2, h1]`. Only digest cells are published; the
/// preimage and tail cells live in the chip's `raw` advice column.
#[derive(Clone, Debug)]
pub struct SecretChainedHashCircuit {
    preimage: Vec<Value<Fr>>,
    tail: Vec<Value<Fr>>,
    with_witness: bool,
}

impl SecretChainedHashCircuit {
    /// Builds the circuit for a fixed 3-value preimage and 2-value tail.
    pub fn new(preimage: [Fr; 3], tail: [Fr; 2]) -> Self {
        Self {
            preimage: preimage.iter().copied().map(Value::known).collect(),
            tail: tail.iter().copied().map(Value::known).collect(),
            with_witness: true,
        }
    }

    /// Rows assigned by the chained layout.
    pub fn rows() -> usize {
        CHAINED_ROWS
    }
}

impl Default for SecretChainedHashCircuit {
    fn default() -> Self {
        Self {
            preimage: vec![Value::unknown(); 3],
            tail: vec![Value::unknown(); 2],
            with_witness: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChainedConfig {
    poseidon2: Poseidon2Halo2Config,
    gadgets: GadgetConfig,
}

impl Circuit<Fr> for SecretChainedHashCircuit {
    type Config = ChainedConfig;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2Chip::configure(meta);
        let gadgets = GadgetConfig::configure(meta);
        ChainedConfig { poseidon2, gadgets }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        let chip = Poseidon2Chip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let preimage = &self.preimage;
        let tail = &self.tail;
        let with_witness = self.with_witness;

        let (h1_cell, h2_cell) = layouter.assign_region(
            || "secret chained poseidon2",
            |mut region| {
                let mut first_inputs = Vec::with_capacity(preimage.len());
                for (index, value) in preimage.iter().enumerate() {
                    let assigned = if with_witness {
                        *value
                    } else {
                        Value::unknown()
                    };
                    let cell = gadgets.assign_value(&mut region, index, assigned)?.cell;
                    first_inputs.push(Poseidon2Input {
                        cell,
                        value: assigned,
                    });
                }
                let h1 = chip.hash(&mut region, 0, &first_inputs)?;

                let base = hash_circuit_rows(preimage.len());
                let h1_value = first_inputs
                    .iter()
                    .map(|input| input.value)
                    .collect::<Value<Vec<Fr>>>()
                    .map(|values| hash_output(&values));
                let mut chained_inputs = Vec::with_capacity(1 + tail.len());
                chained_inputs.push(Poseidon2Input {
                    cell: h1[0],
                    value: h1_value,
                });
                for (index, value) in tail.iter().enumerate() {
                    let assigned = if with_witness {
                        *value
                    } else {
                        Value::unknown()
                    };
                    let cell = gadgets
                        .assign_value(&mut region, base + index, assigned)?
                        .cell;
                    chained_inputs.push(Poseidon2Input {
                        cell,
                        value: assigned,
                    });
                }
                let h2 = chip.hash(&mut region, base, &chained_inputs)?;
                Ok((h1[0], h2[0]))
            },
        )?;

        layouter.constrain_instance(h2_cell, config.poseidon2.instance_column(), 0);
        layouter.constrain_instance(h1_cell, config.poseidon2.instance_column(), 1);
        Ok(())
    }
}

impl ApprovedCircuit for SecretChainedHashCircuit {
    fn profile() -> CircuitProfile {
        CircuitProfile::new(
            CHAINED_CIRCUIT_ID,
            CIRCUIT_VERSION,
            8,
            15,
            CHAINED_WITNESS_VALUES * 32,
            CHAINED_INSTANCE_COLUMNS,
        )
        .with_bounds(64 * 1024, 64 * 1024 * 1024, 2 * 1024 * 1024)
    }

    fn from_witness(bytes: &[u8]) -> Result<Self, c_int> {
        if bytes.len() != CHAINED_WITNESS_VALUES * 32 {
            return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
        }
        let mut values = [Fr::from(0u64); CHAINED_WITNESS_VALUES];
        for (index, chunk) in bytes.chunks_exact(32).enumerate() {
            values[index] = decode_fr_be(chunk)?;
        }
        Ok(Self::new(
            [values[0], values[1], values[2]],
            [values[3], values[4]],
        ))
    }
}

/// Host-side public values for [`SecretChainedHashCircuit`]: `[h2, h1]`.
pub fn chained_instance(preimage: [Fr; 3], tail: [Fr; 2]) -> [Fr; 2] {
    let h1 = hash_output(&preimage);
    let h2 = hash_output(&[h1, tail[0], tail[1]]);
    [h2, h1]
}

/// Rejects non-canonical witness encodings at the FFI boundary.
///
/// Kept as a small public helper so the fixture generator and negative tests
/// can check the same decoder path the canister uses.
pub fn decode_witness_fr(bytes: &[u8]) -> Result<Fr, c_int> {
    if bytes.len() != 32 {
        return Err(RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT);
    }
    decode_fr_be(bytes)
}

// ---------------------------------------------------------------------------
// Pinned-VK canister (wasm32 + `canister` feature only)
// ---------------------------------------------------------------------------

#[cfg(all(feature = "canister", target_arch = "wasm32"))]
mod canister {
    use super::*;
    use rust_crypto_ffi::halo2_ipa::HALO2_IPA_BN254_VK_V2_MAGIC;
    use rust_crypto_ffi::halo2_ipa::{
        HALO2_IPA_BN254_MAX_INSTANCE_COLUMNS, HALO2_IPA_BN254_MAX_INSTANCE_VALUES,
    };
    use rust_crypto_ffi::halo2_ipa_registry::verify;
    use rust_crypto_ffi::{
        RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT, RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY, RUSTCRYPTO_OK,
    };

    /// V2 VK envelope header: magic (8) + circuit id (4) + k (4) + len (4).
    const VK_HEADER_LEN: usize = 20;
    /// `"RCH2IPF1"` magic + `proof_len u32 BE`.
    const PROOF_HEADER_LEN: usize = 12;
    /// Same bound as `rustcrypto-ffi`'s private `MAX_INSTANCES_BLOB_LEN`.
    const MAX_INSTANCES_BYTES: usize =
        8 + 4 + HALO2_IPA_BN254_MAX_INSTANCE_COLUMNS * 4 + HALO2_IPA_BN254_MAX_INSTANCE_VALUES * 32;

    const APPROVED_U128_VK: &[u8] = include_bytes!(env!("HALO2_IPA_COMPOSITE_U128_VK"));
    const APPROVED_MERKLE2_VK: &[u8] = include_bytes!(env!("HALO2_IPA_COMPOSITE_MERKLE2_VK"));
    const APPROVED_MERKLE2_DOMAIN_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_MERKLE2_DOMAIN_VK"));
    const APPROVED_CHAINED_VK: &[u8] = include_bytes!(env!("HALO2_IPA_COMPOSITE_CHAINED_VK"));
    const APPROVED_RANGE_LOOKUP_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP_VK"));
    const APPROVED_RANGE_LOOKUP4_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_VK"));
    const APPROVED_RANGE_LOOKUP4_K10_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K10_VK"));
    const APPROVED_RANGE_LOOKUP4_K11_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K11_VK"));
    const APPROVED_RANGE_LOOKUP4_K12_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K12_VK"));
    const APPROVED_RANGE_LOOKUP4_K13_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP4_K13_VK"));
    const APPROVED_RANGE_LOOKUP8_K10_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K10_VK"));
    const APPROVED_RANGE_LOOKUP8_K11_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K11_VK"));
    const APPROVED_RANGE_LOOKUP8_K12_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K12_VK"));
    const APPROVED_RANGE_LOOKUP8_K13_VK: &[u8] =
        include_bytes!(env!("HALO2_IPA_COMPOSITE_RANGE_LOOKUP8_K13_VK"));

    /// Fail-closed entropy stub: the verifier never consumes randomness.
    fn no_entropy(_dest: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }

    getrandom::register_custom_getrandom!(no_entropy);

    #[link(wasm_import_module = "ic0")]
    unsafe extern "C" {
        fn msg_arg_data_size() -> i32;
        fn msg_arg_data_copy(dst: i32, offset: i32, size: i32);
        fn msg_reply_data_append(src: i32, size: i32);
        fn msg_reply();
        fn performance_counter(counter: i32) -> i64;
    }

    fn memory_pages() -> u32 {
        core::arch::wasm32::memory_size(0) as u32
    }

    /// Checks the compile-time pinned VK header before any proof is read.
    ///
    /// `expected_k` is `Some(k)` for the k-scaled methods, which pins the
    /// header `k` exactly in addition to the VK bytes. The historical methods
    /// pass `None` and keep their original min/max range check.
    fn pinned_vk_status<C: ApprovedCircuit>(vk: &[u8], expected_k: Option<u32>) -> c_int {
        let profile = C::profile();
        if vk.len() < VK_HEADER_LEN || &vk[..8] != HALO2_IPA_BN254_VK_V2_MAGIC {
            return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
        }
        let circuit_id = u32::from_be_bytes([vk[8], vk[9], vk[10], vk[11]]);
        let k = u32::from_be_bytes([vk[12], vk[13], vk[14], vk[15]]);
        let vk_len = u32::from_be_bytes([vk[16], vk[17], vk[18], vk[19]]) as usize;
        if circuit_id != profile.circuit_id
            || !(profile.min_k..=profile.max_k).contains(&k)
            || expected_k.is_some_and(|expected| expected != k)
            || vk_len != vk.len() - VK_HEADER_LEN
        {
            return RUSTCRYPTO_ERR_INVALID_VERIFYING_KEY;
        }
        RUSTCRYPTO_OK
    }

    /// Derives the proof/instances split from the proof envelope header.
    fn split_argument<C: ApprovedCircuit>(total: usize) -> Option<(usize, usize)> {
        let profile = C::profile();
        if total < PROOF_HEADER_LEN {
            return None;
        }
        let mut header = [0u8; PROOF_HEADER_LEN];
        unsafe {
            msg_arg_data_copy(header.as_mut_ptr() as i32, 0, PROOF_HEADER_LEN as i32);
        }
        if &header[..8] != b"RCH2IPF1" {
            return None;
        }
        let proof_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        if proof_len == 0 || proof_len > profile.max_proof_len {
            return None;
        }
        let proof_total = PROOF_HEADER_LEN.checked_add(proof_len)?;
        if proof_total >= total {
            return None;
        }
        let instances_len = total - proof_total;
        if instances_len > MAX_INSTANCES_BYTES {
            return None;
        }
        Some((proof_total, instances_len))
    }

    fn run_update_with_k<C: ApprovedCircuit>(approved_vk: &[u8], expected_k: Option<u32>) {
        let total = unsafe { msg_arg_data_size() };
        let profile = C::profile();
        let max_argument = profile.max_proof_len + MAX_INSTANCES_BYTES + PROOF_HEADER_LEN;
        let mut status = RUSTCRYPTO_ERR_INVALID_LENGTH;
        let mut instructions = 0u64;

        if total > 0 && (total as usize) <= max_argument {
            let total = total as usize;
            if let Some((proof_total, instances_len)) = split_argument::<C>(total) {
                // The pinned key is validated before the proof is copied or
                // decoded, even though it is a compile-time constant.
                status = pinned_vk_status::<C>(approved_vk, expected_k);
                if status == RUSTCRYPTO_OK {
                    let mut input = vec![0u8; total];
                    unsafe {
                        msg_arg_data_copy(input.as_mut_ptr() as i32, 0, total as i32);
                    }
                    let start = unsafe { performance_counter(0) };
                    status = match verify::<C>(
                        approved_vk,
                        &input[..proof_total],
                        &input[proof_total..proof_total + instances_len],
                    ) {
                        Ok(()) => RUSTCRYPTO_OK,
                        Err(error) => error,
                    };
                    instructions = (unsafe { performance_counter(0) } - start) as u64;
                }
            } else {
                status = RUSTCRYPTO_ERR_INVALID_PROOF_FORMAT;
            }
        }

        let mut reply = [0u8; 16];
        reply[..4].copy_from_slice(&status.to_le_bytes());
        reply[4..12].copy_from_slice(&instructions.to_le_bytes());
        reply[12..].copy_from_slice(&memory_pages().to_le_bytes());
        unsafe {
            msg_reply_data_append(reply.as_ptr() as i32, reply.len() as i32);
            msg_reply();
        }
    }

    fn run_update<C: ApprovedCircuit>(approved_vk: &[u8]) {
        run_update_with_k::<C>(approved_vk, None);
    }

    /// Like [`run_update`], but also pins the VK header `k` to `expected_k`.
    fn run_update_at_k<C: ApprovedCircuit>(approved_vk: &[u8], expected_k: u32) {
        run_update_with_k::<C>(approved_vk, Some(expected_k));
    }

    /// `proof || instances` for [`U128Circuit`].
    #[unsafe(export_name = "canister_update verify_u128")]
    pub extern "C" fn verify_u128() {
        run_update::<U128Circuit>(APPROVED_U128_VK);
    }

    /// `proof || instances` for the plain two-path Merkle circuit.
    #[unsafe(export_name = "canister_update verify_merkle2")]
    pub extern "C" fn verify_merkle2() {
        run_update::<TwoPathMerkleCircuit<MERKLE_DEPTH, false>>(APPROVED_MERKLE2_VK);
    }

    /// `proof || instances` for the domain-separated two-path Merkle circuit.
    #[unsafe(export_name = "canister_update verify_merkle2_domain")]
    pub extern "C" fn verify_merkle2_domain() {
        run_update::<TwoPathMerkleCircuit<MERKLE_DEPTH, true>>(APPROVED_MERKLE2_DOMAIN_VK);
    }

    /// `proof || instances` for [`SecretChainedHashCircuit`].
    #[unsafe(export_name = "canister_update verify_chained")]
    pub extern "C" fn verify_chained() {
        run_update::<SecretChainedHashCircuit>(APPROVED_CHAINED_VK);
    }

    /// `proof || instances` for the 8-bit range lookup composite.
    #[unsafe(export_name = "canister_update verify_range_lookup8")]
    pub extern "C" fn verify_range_lookup8() {
        run_update::<RangeU128LookupCircuit<8>>(APPROVED_RANGE_LOOKUP_VK);
    }

    /// `proof || instances` for the 4-bit range lookup comparison variant.
    #[unsafe(export_name = "canister_update verify_range_lookup4")]
    pub extern "C" fn verify_range_lookup4() {
        run_update::<RangeU128LookupCircuit<4>>(APPROVED_RANGE_LOOKUP4_VK);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<4>` pinned at `k = 10`.
    #[unsafe(export_name = "canister_update verify_range_lookup4_k10")]
    pub extern "C" fn verify_range_lookup4_k10() {
        run_update_at_k::<RangeU128LookupCircuit<4>>(APPROVED_RANGE_LOOKUP4_K10_VK, 10);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<4>` pinned at `k = 11`.
    #[unsafe(export_name = "canister_update verify_range_lookup4_k11")]
    pub extern "C" fn verify_range_lookup4_k11() {
        run_update_at_k::<RangeU128LookupCircuit<4>>(APPROVED_RANGE_LOOKUP4_K11_VK, 11);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<4>` pinned at `k = 12`.
    #[unsafe(export_name = "canister_update verify_range_lookup4_k12")]
    pub extern "C" fn verify_range_lookup4_k12() {
        run_update_at_k::<RangeU128LookupCircuit<4>>(APPROVED_RANGE_LOOKUP4_K12_VK, 12);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<4>` pinned at `k = 13`.
    #[unsafe(export_name = "canister_update verify_range_lookup4_k13")]
    pub extern "C" fn verify_range_lookup4_k13() {
        run_update_at_k::<RangeU128LookupCircuit<4>>(APPROVED_RANGE_LOOKUP4_K13_VK, 13);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<8>` pinned at `k = 10`.
    #[unsafe(export_name = "canister_update verify_range_lookup8_k10")]
    pub extern "C" fn verify_range_lookup8_k10() {
        run_update_at_k::<RangeU128LookupCircuit<8>>(APPROVED_RANGE_LOOKUP8_K10_VK, 10);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<8>` pinned at `k = 11`.
    #[unsafe(export_name = "canister_update verify_range_lookup8_k11")]
    pub extern "C" fn verify_range_lookup8_k11() {
        run_update_at_k::<RangeU128LookupCircuit<8>>(APPROVED_RANGE_LOOKUP8_K11_VK, 11);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<8>` pinned at `k = 12`.
    #[unsafe(export_name = "canister_update verify_range_lookup8_k12")]
    pub extern "C" fn verify_range_lookup8_k12() {
        run_update_at_k::<RangeU128LookupCircuit<8>>(APPROVED_RANGE_LOOKUP8_K12_VK, 12);
    }

    /// `proof || instances` for `RangeU128LookupCircuit<8>` pinned at `k = 13`.
    #[unsafe(export_name = "canister_update verify_range_lookup8_k13")]
    pub extern "C" fn verify_range_lookup8_k13() {
        run_update_at_k::<RangeU128LookupCircuit<8>>(APPROVED_RANGE_LOOKUP8_K13_VK, 13);
    }
}
