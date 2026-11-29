//! Application-independent benchmark for the opt-in Halo2 IPA / BN254
//! `RangeLookupChip` versus the existing bit-decomposition range check.
//!
//! The benchmark compares three range-check variants on the same logical
//! statements:
//!
//! * `bit` — `GadgetConfig::range_check_u64/u128` (1-bit decomposition),
//! * `lookup4` — `RangeLookupChip<4>` (fixed table `0..=15`),
//! * `lookup8` — `RangeLookupChip<8>` (fixed table `0..=255`).
//!
//! The required circuits are:
//!
//! 1. private `u64` range check with a public copy of the input,
//! 2. private `u128` range check with a public copy of the input,
//! 3. the same statement shape as the library `Poseidon2U128ExampleCircuit`
//!    (`range×3 + add + boolean + select + equality`, overflow rejected),
//! 4. secret preimage echo: `range_check_u128(limb)` plus a packed
//!    `Poseidon2PackedChip` sponge, exposing `[digest, limb]`,
//! 5. two independent depth-32 packed Poseidon2 Merkle paths plus multiple
//!    range checks (`u128` leaf, `u64` level-0 sibling), 64 boolean direction
//!    gadgets and 128 conditional selects.
//!
//! Nothing here is an asset/ledger statement. The circuits are example-local
//! and application-independent. The witness RNG is a fixed test-only
//! `StdRng` seed; the production C ABI prover still uses `OsRng`.
//!
//! For every variant the example records the assigned rows, table rows,
//! column/selector/lookup/degree shape, minimum `k` derived from
//! `ConstraintSystem::minimum_rows()` / `blinding_factors()` and the actual
//! assignment, plus VK/PK/proof bytes and keygen/prove/verify time. Each case
//! is measured at the variant's **minimum k** and, where the variants differ,
//! at a **common k** so the lookup argument's pure overhead is separated from
//! the table/row trade-off.
//!
//! Usage:
//!
//! ```text
//! cargo run --locked --release --example halo2_range_lookup_bench
//! cargo build --locked --release --example halo2_range_lookup_bench --target wasm32-wasip1
//! ```
//!
//! JSON goes to stdout (one object); a human-readable table goes to stderr.
//! On `wasm32-wasip1` only the `u64` case is executed (a smoke subset) because
//! the full cross-case benchmark is a native release measurement.

use halo2_axiom::SerdeFormat;
use halo2_axiom::circuit::{Cell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_axiom::dev::MockProver;
use halo2_axiom::halo2curves::bn256::{Fr, G1Affine};
use halo2_axiom::halo2curves::ff::PrimeField as _;
use halo2_axiom::plonk::{
    Advice, Circuit, Column, ConstraintSystem, Error, Instance, ProvingKey, VerifyingKey,
    create_proof, keygen_pk, keygen_vk, verify_proof,
};
use halo2_axiom::poly::VerificationStrategy;
use halo2_axiom::poly::commitment::ParamsProver;
use halo2_axiom::poly::ipa::commitment::{IPACommitmentScheme, ParamsIPA};
use halo2_axiom::poly::ipa::multiopen::{ProverIPA, VerifierIPA};
use halo2_axiom::poly::ipa::strategy::SingleStrategy;
use halo2_axiom::transcript::{
    Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rust_crypto_ffi::halo2_range_lookup::{
    RANGE_LOOKUP_WIDTH_4, RANGE_LOOKUP_WIDTH_8, RangeLookupChip,
};
use rust_crypto_ffi::poseidon2_chip::{GadgetConfig, GadgetValue, merkle_root};
use rust_crypto_ffi::poseidon2_halo2::{
    Poseidon2Input, Poseidon2PackedChip, Poseidon2PackedHalo2Config, hash_output,
    packed_hash_circuit_rows,
};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::time::Instant;

/// Depth of both packed Merkle paths.
const MERKLE_DEPTH: usize = 32;

/// Maximum `k` this example will derive or request.
const MAX_K: u32 = 15;

/// V2 key envelope overhead: magic (8) + circuit id (4) + k (4) + length (4).
const KEY_ENVELOPE_OVERHEAD: usize = 20;

/// V1 proof envelope overhead: magic (8) + length (4).
const PROOF_ENVELOPE_OVERHEAD: usize = 12;

const TARGET: &str = if cfg!(target_os = "wasi") {
    "wasm32-wasip1"
} else {
    "native"
};

// ---------------------------------------------------------------------------
// Range-check variants
// ---------------------------------------------------------------------------

/// A range-check implementation selected at compile time.
///
/// The trait keeps the statement circuits generic so `bit`, `lookup4` and
/// `lookup8` run exactly the same statement with the same inputs. The
/// `GadgetConfig` is passed separately: the bit baseline needs it for its
/// decomposition, while the lookup variants ignore it and do not configure the
/// arithmetic gadget columns. Composite circuits that also use add/select pass
/// `Some(&GadgetConfig)`.
trait RangeMode: Clone + Copy + 'static {
    type Config: Clone;

    /// Whether the range check itself is `GadgetConfig` (the bit baseline).
    /// Lookup modes do not configure or use the arithmetic gadget columns.
    const NEEDS_GADGETS: bool;

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config;
    fn load_table(config: &Self::Config, layouter: &mut impl Layouter<Fr>) -> Result<(), Error>;
    fn rows_u64(config: &Self::Config) -> usize;
    fn rows_u128(config: &Self::Config) -> usize;
    fn table_rows(config: &Self::Config) -> usize;
    fn check_u64(
        config: &Self::Config,
        gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error>;
    fn check_u128(
        config: &Self::Config,
        gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error>;
}

#[derive(Clone, Copy)]
struct BitMode;

impl RangeMode for BitMode {
    type Config = ();

    const NEEDS_GADGETS: bool = true;

    fn configure(_meta: &mut ConstraintSystem<Fr>) {}
    fn load_table(_config: &(), _layouter: &mut impl Layouter<Fr>) -> Result<(), Error> {
        Ok(())
    }
    fn rows_u64(_config: &()) -> usize {
        64 + 1
    }
    fn rows_u128(_config: &()) -> usize {
        128 + 1
    }
    fn table_rows(_config: &()) -> usize {
        0
    }
    fn check_u64(
        _config: &(),
        gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        gadgets
            .expect("bit mode requires GadgetConfig")
            .range_check_u64(region, base, input)
    }
    fn check_u128(
        _config: &(),
        gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        gadgets
            .expect("bit mode requires GadgetConfig")
            .range_check_u128(region, base, input)
    }
}

#[derive(Clone, Copy)]
struct Lookup4Mode;

impl RangeMode for Lookup4Mode {
    type Config = RangeLookupChip<RANGE_LOOKUP_WIDTH_4>;

    const NEEDS_GADGETS: bool = false;

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        RangeLookupChip::new(RangeLookupChip::<RANGE_LOOKUP_WIDTH_4>::configure(meta))
    }
    fn load_table(config: &Self::Config, layouter: &mut impl Layouter<Fr>) -> Result<(), Error> {
        config.load_table(layouter)
    }
    fn rows_u64(config: &Self::Config) -> usize {
        config.rows_u64()
    }
    fn rows_u128(config: &Self::Config) -> usize {
        config.rows_u128()
    }
    fn table_rows(_config: &Self::Config) -> usize {
        1 << RANGE_LOOKUP_WIDTH_4
    }
    fn check_u64(
        config: &Self::Config,
        _gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        config.range_check_u64(region, base, input)
    }
    fn check_u128(
        config: &Self::Config,
        _gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        config.range_check_u128(region, base, input)
    }
}

#[derive(Clone, Copy)]
struct Lookup8Mode;

impl RangeMode for Lookup8Mode {
    type Config = RangeLookupChip<RANGE_LOOKUP_WIDTH_8>;

    const NEEDS_GADGETS: bool = false;

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        RangeLookupChip::new(RangeLookupChip::<RANGE_LOOKUP_WIDTH_8>::configure(meta))
    }
    fn load_table(config: &Self::Config, layouter: &mut impl Layouter<Fr>) -> Result<(), Error> {
        config.load_table(layouter)
    }
    fn rows_u64(config: &Self::Config) -> usize {
        config.rows_u64()
    }
    fn rows_u128(config: &Self::Config) -> usize {
        config.rows_u128()
    }
    fn table_rows(_config: &Self::Config) -> usize {
        1 << RANGE_LOOKUP_WIDTH_8
    }
    fn check_u64(
        config: &Self::Config,
        _gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        config.range_check_u64(region, base, input)
    }
    fn check_u128(
        config: &Self::Config,
        _gadgets: Option<&GadgetConfig>,
        region: &mut Region<'_, Fr>,
        base: usize,
        input: GadgetValue,
    ) -> Result<GadgetValue, Error> {
        config.range_check_u128(region, base, input)
    }
}

// ---------------------------------------------------------------------------
// Shape helpers
// ---------------------------------------------------------------------------

/// A circuit that reports its assigned rows for a configured instance.
///
/// `rows` is the number of advice/gadget rows the circuit actually assigns,
/// including the last accumulator row. It is witness-independent.
trait BenchCircuit: Circuit<Fr> + Clone {
    fn rows(&self, config: &Self::Config) -> usize;
    fn table_rows(&self, config: &Self::Config) -> usize;
}

#[derive(Clone, Copy, Debug)]
struct Shape {
    rows: usize,
    table_rows: usize,
    min_k: u32,
    n_at_min_k: usize,
    usable_rows_at_min_k: usize,
    blinding_factors: usize,
    minimum_rows: usize,
    advice_columns: usize,
    fixed_columns: usize,
    equality_columns: usize,
    instance_columns: usize,
    selectors: usize,
    lookup_arguments: usize,
    gate_degree: usize,
}

fn shape_of<C: BenchCircuit>(circuit: &C) -> Shape {
    let mut cs = ConstraintSystem::<Fr>::default();
    let config = C::configure(&mut cs);
    let rows = circuit.rows(&config);
    let table_rows = circuit.table_rows(&config);
    let blinding_factors = cs.blinding_factors();
    let minimum_rows = cs.minimum_rows();

    let mut k = 1u32;
    while k <= MAX_K {
        let n = 1usize << k;
        let usable = n - (blinding_factors + 1);
        if n >= minimum_rows && rows <= usable && table_rows <= usable {
            break;
        }
        k += 1;
    }
    assert!(k <= MAX_K, "minimum k exceeded {MAX_K}: rows={rows}");
    let n_at_min_k = 1usize << k;

    Shape {
        rows,
        table_rows,
        min_k: k,
        n_at_min_k,
        usable_rows_at_min_k: n_at_min_k - (blinding_factors + 1),
        blinding_factors,
        minimum_rows,
        advice_columns: cs.num_advice_columns(),
        fixed_columns: cs.num_fixed_columns(),
        equality_columns: cs.permutation().get_columns().len(),
        instance_columns: cs.num_instance_columns(),
        selectors: cs.num_selectors(),
        lookup_arguments: cs.lookups().len(),
        gate_degree: cs.degree(),
    }
}

// ---------------------------------------------------------------------------
// Circuit 1/2: single u64 / u128 range check with a public copy
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SingleRangeConfig<M: RangeMode> {
    gadgets: Option<GadgetConfig>,
    mode: M::Config,
    input: Column<Advice>,
    instance: Column<Instance>,
}

#[derive(Clone)]
struct SingleRangeCircuit<M: RangeMode> {
    bits: usize,
    value: Value<Fr>,
    _mode: PhantomData<M>,
}

impl<M: RangeMode> SingleRangeCircuit<M> {
    fn new(bits: usize, value: Fr) -> Self {
        assert!(bits == 64 || bits == 128);
        Self {
            bits,
            value: Value::known(value),
            _mode: PhantomData,
        }
    }
}

impl<M: RangeMode> Circuit<Fr> for SingleRangeCircuit<M> {
    type Config = SingleRangeConfig<M>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            bits: self.bits,
            value: Value::unknown(),
            _mode: PhantomData,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        // The lookup variants do not add the arithmetic gadget columns; only
        // the bit baseline needs `GadgetConfig` for its decomposition.
        let gadgets = if M::NEEDS_GADGETS {
            Some(GadgetConfig::configure(meta))
        } else {
            None
        };
        let mode = M::configure(meta);
        let input = meta.advice_column();
        meta.enable_equality(input);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        SingleRangeConfig {
            gadgets,
            mode,
            input,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        M::load_table(&config.mode, &mut layouter)?;
        let bits = self.bits;
        let value = self.value;

        let checked = layouter.assign_region(
            || "single range check",
            |mut region| {
                let cell = region.assign_advice(config.input, 0, value).cell();
                let input = GadgetValue { cell, value };
                let checked = if bits == 64 {
                    M::check_u64(&config.mode, config.gadgets.as_ref(), &mut region, 0, input)?
                } else {
                    M::check_u128(&config.mode, config.gadgets.as_ref(), &mut region, 0, input)?
                };
                Ok(checked.cell)
            },
        )?;

        layouter.constrain_instance(checked, config.instance, 0);
        Ok(())
    }
}

impl<M: RangeMode> BenchCircuit for SingleRangeCircuit<M> {
    fn rows(&self, config: &Self::Config) -> usize {
        if self.bits == 64 {
            M::rows_u64(&config.mode)
        } else {
            M::rows_u128(&config.mode)
        }
    }

    fn table_rows(&self, config: &Self::Config) -> usize {
        M::table_rows(&config.mode)
    }
}

// ---------------------------------------------------------------------------
// Circuit 3: u128 x3 + add + boolean/select/equality (library example shape)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct U128CompositeConfig<M: RangeMode> {
    gadgets: GadgetConfig,
    mode: M::Config,
    instance: Column<Instance>,
}

/// Same statement as `Poseidon2U128ExampleCircuit`:
/// instance `[a + b, cond ? a : b]` with secret `a`, `b`, `cond`.
///
/// The layout is compact (no fixed gaps), so the bit row count (393) is lower
/// than the library fixture's 418 rows, which deliberately leaves gaps. The
/// statement and overflow semantics are identical: `a`, `b` and `a + b` are
/// all `< 2^128`, so field addition is a checked u128 addition.
#[derive(Clone)]
struct U128CompositeCircuit<M: RangeMode> {
    a: Value<Fr>,
    b: Value<Fr>,
    cond: Value<Fr>,
    _mode: PhantomData<M>,
}

impl<M: RangeMode> U128CompositeCircuit<M> {
    fn new(a: Fr, b: Fr, cond: Fr) -> Self {
        Self {
            a: Value::known(a),
            b: Value::known(b),
            cond: Value::known(cond),
            _mode: PhantomData,
        }
    }
}

impl<M: RangeMode> Circuit<Fr> for U128CompositeCircuit<M> {
    type Config = U128CompositeConfig<M>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            a: Value::unknown(),
            b: Value::unknown(),
            cond: Value::unknown(),
            _mode: PhantomData,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let gadgets = GadgetConfig::configure(meta);
        let mode = M::configure(meta);
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        U128CompositeConfig {
            gadgets,
            mode,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        M::load_table(&config.mode, &mut layouter)?;
        let gadgets = &config.gadgets;
        let mode = &config.mode;
        let rows_u128 = M::rows_u128(mode);

        let (sum_cell, selected_cell) = layouter.assign_region(
            || "u128 range/add/select",
            |mut region| {
                let a = gadgets.assign_value(&mut region, 0, self.a)?;
                let b = gadgets.assign_value(&mut region, 1, self.b)?;

                // Two independent 128-bit range checks.
                M::check_u128(mode, Some(gadgets), &mut region, 2, a)?;
                let base_b = 2 + rows_u128;
                M::check_u128(mode, Some(gadgets), &mut region, base_b, b)?;

                let add_at = base_b + rows_u128;
                let sum = gadgets.add(&mut region, add_at, a, b)?;
                let sum_base = add_at + 1;
                // `a, b < 2^128` and `p > 2^254`, so a satisfied range check on
                // `sum` is exactly a no-overflow check.
                M::check_u128(mode, Some(gadgets), &mut region, sum_base, sum)?;

                let cond_at = sum_base + rows_u128;
                let cond = gadgets.assign_boolean(&mut region, cond_at, self.cond)?;
                let selected = gadgets.select(&mut region, cond_at + 1, cond, a, b)?;
                // Exercise the equality gadget too; the bit stays constrained
                // but, as in the library example, it is not published.
                gadgets.is_equal(&mut region, cond_at + 2, a, b)?;

                Ok((sum.cell, selected.cell))
            },
        )?;

        layouter.constrain_instance(sum_cell, config.instance, 0);
        layouter.constrain_instance(selected_cell, config.instance, 1);
        Ok(())
    }
}

impl<M: RangeMode> BenchCircuit for U128CompositeCircuit<M> {
    fn rows(&self, config: &Self::Config) -> usize {
        // a, b at 0..=1; three u128 checks; add; boolean; select; equality.
        6 + 3 * M::rows_u128(&config.mode)
    }

    fn table_rows(&self, config: &Self::Config) -> usize {
        M::table_rows(&config.mode)
    }
}

// ---------------------------------------------------------------------------
// Circuit 4: secret preimage echo + packed hash + u128 range check
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SecretPreimageConfig<M: RangeMode> {
    poseidon2: Poseidon2PackedHalo2Config,
    gadgets: GadgetConfig,
    mode: M::Config,
    input: Column<Advice>,
    instance: Column<Instance>,
}

/// `h = Poseidon2Packed(preimage)`, `range_check_u128(preimage[0])`.
///
/// Instance `[h, preimage[0]]`: the digest and the range-checked limb are
/// public. The preimage limbs are private advice cells; the range chip's final
/// accumulator is copy-constrained to `preimage[0]`, so the range constraint
/// participates in the public statement.
#[derive(Clone)]
struct SecretPreimageCircuit<M: RangeMode> {
    preimage: Vec<Fr>,
    with_witness: bool,
    _mode: PhantomData<M>,
}

impl<M: RangeMode> SecretPreimageCircuit<M> {
    fn new(preimage: Vec<Fr>) -> Self {
        Self {
            preimage,
            with_witness: true,
            _mode: PhantomData,
        }
    }

    fn rows(&self) -> usize {
        packed_hash_circuit_rows(self.preimage.len())
    }
}

impl<M: RangeMode> Circuit<Fr> for SecretPreimageCircuit<M> {
    type Config = SecretPreimageConfig<M>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self {
            preimage: self.preimage.clone(),
            with_witness: false,
            _mode: PhantomData,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2PackedChip::configure(meta);
        let instance = poseidon2.instance_column();
        meta.enable_equality(instance);
        let gadgets = GadgetConfig::configure(meta);
        let mode = M::configure(meta);
        let input = meta.advice_column();
        meta.enable_equality(input);
        SecretPreimageConfig {
            poseidon2,
            gadgets,
            mode,
            input,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        M::load_table(&config.mode, &mut layouter)?;
        let preimage = &self.preimage;
        let with_witness = self.with_witness;
        let chip = Poseidon2PackedChip::new(config.poseidon2.clone());
        let hash_rows = packed_hash_circuit_rows(preimage.len());

        let (digest_cell, limb_cell) = layouter.assign_region(
            || "secret preimage echo",
            |mut region| {
                let mut inputs = Vec::with_capacity(preimage.len());
                for (index, value) in preimage.iter().enumerate() {
                    let assigned = if with_witness {
                        Value::known(*value)
                    } else {
                        Value::unknown()
                    };
                    let cell = region.assign_advice(config.input, index, assigned).cell();
                    inputs.push(Poseidon2Input {
                        cell,
                        value: assigned,
                    });
                }

                let digest = chip.hash(&mut region, 0, &inputs)?;
                let limb = GadgetValue {
                    cell: inputs[0].cell,
                    value: inputs[0].value,
                };
                let checked = M::check_u128(
                    &config.mode,
                    Some(&config.gadgets),
                    &mut region,
                    hash_rows,
                    limb,
                )?;
                Ok((digest[0], checked.cell))
            },
        )?;

        layouter.constrain_instance(digest_cell, config.instance, 0);
        layouter.constrain_instance(limb_cell, config.instance, 1);
        Ok(())
    }
}

impl<M: RangeMode> BenchCircuit for SecretPreimageCircuit<M> {
    fn rows(&self, config: &Self::Config) -> usize {
        self.rows() + M::rows_u128(&config.mode)
    }

    fn table_rows(&self, config: &Self::Config) -> usize {
        M::table_rows(&config.mode)
    }
}

// ---------------------------------------------------------------------------
// Circuit 5: two depth-32 packed Merkle paths + multiple range/limb/select
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TwoPathConfig<M: RangeMode> {
    poseidon2: Poseidon2PackedHalo2Config,
    gadgets: GadgetConfig,
    mode: M::Config,
    instance: Column<Instance>,
}

#[derive(Clone)]
struct TwoPathPackedMerkleCircuit<M: RangeMode, const DEPTH: usize> {
    leaves: [Value<Fr>; 2],
    siblings: [[Value<Fr>; DEPTH]; 2],
    directions: [[Value<Fr>; DEPTH]; 2],
    _mode: PhantomData<M>,
}

impl<M: RangeMode, const DEPTH: usize> TwoPathPackedMerkleCircuit<M, DEPTH> {
    fn new(leaves: [Fr; 2], siblings: [[Fr; DEPTH]; 2], directions: [[Fr; DEPTH]; 2]) -> Self {
        Self {
            leaves: leaves.map(Value::known),
            siblings: siblings.map(|path| path.map(Value::known)),
            directions: directions.map(|path| path.map(Value::known)),
            _mode: PhantomData,
        }
    }

    fn hash_rows() -> usize {
        DEPTH * packed_hash_circuit_rows(2)
    }
}

impl<M: RangeMode, const DEPTH: usize> Default for TwoPathPackedMerkleCircuit<M, DEPTH> {
    fn default() -> Self {
        Self {
            leaves: [Value::unknown(); 2],
            siblings: [[Value::unknown(); DEPTH]; 2],
            directions: [[Value::unknown(); DEPTH]; 2],
            _mode: PhantomData,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assign_packed_merkle_path<M: RangeMode, const DEPTH: usize>(
    region: &mut Region<'_, Fr>,
    chip: &Poseidon2PackedChip,
    gadgets: &GadgetConfig,
    mode: &M::Config,
    hash_base: usize,
    gadget_base: usize,
    range_base: &mut usize,
    leaf: Value<Fr>,
    siblings: &[Value<Fr>; DEPTH],
    directions: &[Value<Fr>; DEPTH],
) -> Result<Cell, Error> {
    let block_rows = packed_hash_circuit_rows(2);
    let mut current = gadgets.assign_value(region, gadget_base + 4 * DEPTH, leaf)?;

    // Range-check the leaf as u128; the same cell is absorbed into the path.
    M::check_u128(mode, Some(gadgets), region, *range_base, current)?;
    *range_base += M::rows_u128(mode);

    for level in 0..DEPTH {
        let row = gadget_base + 4 * level;
        let sibling = gadgets.assign_value(region, row + 3, siblings[level])?;
        let direction = gadgets.assign_boolean(region, row, directions[level])?;
        let left = gadgets.select(region, row + 1, direction, sibling, current)?;
        let right = gadgets.select(region, row + 2, direction, current, sibling)?;

        if level == 0 {
            // A u64 limb-style range check on the sibling that is absorbed at
            // this level. Different column group from the hash, so its rows may
            // overlap the hash rows safely.
            M::check_u64(mode, Some(gadgets), region, *range_base, sibling)?;
            *range_base += M::rows_u64(mode);
        }

        let digest = chip.hash(
            region,
            hash_base + level * block_rows,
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
        )?;

        // Witness value of the chip's own constrained output cell.
        let digest_value = left
            .value
            .zip(right.value)
            .map(|(left, right)| hash_output(&[left, right]));
        current = GadgetValue {
            cell: digest[0],
            value: digest_value,
        };
    }

    Ok(current.cell)
}

impl<M: RangeMode, const DEPTH: usize> Circuit<Fr> for TwoPathPackedMerkleCircuit<M, DEPTH> {
    type Config = TwoPathConfig<M>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = ();

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        let poseidon2 = Poseidon2PackedChip::configure(meta);
        let instance = poseidon2.instance_column();
        meta.enable_equality(instance);
        let gadgets = GadgetConfig::configure(meta);
        let mode = M::configure(meta);
        TwoPathConfig {
            poseidon2,
            gadgets,
            mode,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        M::load_table(&config.mode, &mut layouter)?;
        let chip = Poseidon2PackedChip::new(config.poseidon2.clone());
        let gadgets = &config.gadgets;
        let mode = &config.mode;
        let leaves = self.leaves;
        let siblings = self.siblings;
        let directions = self.directions;
        let span = Self::hash_rows();

        let (root_a, root_b) = layouter.assign_region(
            || "two-path packed merkle + range",
            |mut region| {
                // The bit-decomposition range check reuses the gadget `bit`
                // advice column for its bits. The direction bits also live in
                // that column, so the range calls start after the whole hash
                // span and never overwrite a direction/range cell.
                let mut range_base = 2 * span;
                let root_a = assign_packed_merkle_path::<M, DEPTH>(
                    &mut region,
                    &chip,
                    gadgets,
                    mode,
                    0,
                    0,
                    &mut range_base,
                    leaves[0],
                    &siblings[0],
                    &directions[0],
                )?;
                let root_b = assign_packed_merkle_path::<M, DEPTH>(
                    &mut region,
                    &chip,
                    gadgets,
                    mode,
                    span,
                    span,
                    &mut range_base,
                    leaves[1],
                    &siblings[1],
                    &directions[1],
                )?;
                Ok((root_a, root_b))
            },
        )?;

        layouter.constrain_instance(root_a, config.instance, 0);
        layouter.constrain_instance(root_b, config.instance, 1);
        Ok(())
    }
}

impl<M: RangeMode, const DEPTH: usize> BenchCircuit for TwoPathPackedMerkleCircuit<M, DEPTH> {
    fn rows(&self, config: &Self::Config) -> usize {
        // The 64 packed hash blocks dominate; the two u128 leaf checks and two
        // u64 sibling checks are laid out after the hash span so the bit
        // decomposition never shares a `bit` column row with a direction bit.
        2 * DEPTH * packed_hash_circuit_rows(2)
            + 2 * M::rows_u128(&config.mode)
            + 2 * M::rows_u64(&config.mode)
    }

    fn table_rows(&self, config: &Self::Config) -> usize {
        M::table_rows(&config.mode)
    }
}

// ---------------------------------------------------------------------------
// Measurement harness
// ---------------------------------------------------------------------------

struct ShapeCache<C: BenchCircuit> {
    circuit: C,
    instance: Vec<Fr>,
    shape: Shape,
}

/// One measured (case, variant, k) row.
struct Entry {
    category: &'static str,
    case: &'static str,
    variant: &'static str,
    width: u8,
    k: u32,
    is_min_k: bool,
    is_same_k: bool,
    comparison: &'static str,
    shape: Shape,
    n: usize,
    usable_rows: usize,
    instance_values: Vec<String>,
    vk_bytes: usize,
    vk_envelope_bytes: usize,
    pk_bytes: usize,
    pk_envelope_bytes: usize,
    proof_bytes: usize,
    proof_envelope_bytes: usize,
    params_ms: f64,
    keygen_ms: f64,
    prove_ms: f64,
    verify_ms: f64,
    verified: bool,
    wrong_instance_rejected: bool,
    tampered_proof_rejected: bool,
    out_of_range: Option<(&'static str, bool, bool)>,
    mock_prover_checked: bool,
    mock_prover_verified: bool,
    peak_rss_kib: Option<u64>,
}

fn params_for<'a>(
    cache: &'a mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    k: u32,
) -> (&'a ParamsIPA<G1Affine>, f64) {
    if !cache.contains_key(&k) {
        let start = Instant::now();
        let params = ParamsIPA::<G1Affine>::new(k);
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        cache.insert(k, (params, ms));
    }
    let entry = &cache[&k];
    (&entry.0, entry.1)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn fr_hex_be(value: Fr) -> String {
    let mut le = value.to_repr().as_ref().to_vec();
    le.reverse();
    hex(&le)
}

fn verify_bytes(
    params: &ParamsIPA<G1Affine>,
    vk: &VerifyingKey<G1Affine>,
    proof: &[u8],
    instance: &[Fr],
) -> bool {
    let verifier_params = params.verifier_params();
    let columns: [&[Fr]; 1] = [instance];
    let instances: [&[&[Fr]]; 1] = [&columns];
    let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<G1Affine>>::init(proof);
    verify_proof::<IPACommitmentScheme<G1Affine>, VerifierIPA<_>, _, _, SingleStrategy<_>>(
        verifier_params,
        vk,
        SingleStrategy::new(verifier_params),
        &instances,
        &mut transcript,
    )
    .is_ok()
}

fn prove_bytes<C: BenchCircuit>(
    params: &ParamsIPA<G1Affine>,
    pk: &ProvingKey<G1Affine>,
    circuit: &C,
    instance: &[Fr],
    seed: u8,
) -> Result<Vec<u8>, Error> {
    let mut rng = StdRng::from_seed([seed; 32]);
    let columns: [&[Fr]; 1] = [instance];
    let instances: [&[&[Fr]]; 1] = [&columns];
    let mut transcript =
        Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(Vec::new());
    create_proof::<IPACommitmentScheme<G1Affine>, ProverIPA<_>, _, _, _, _>(
        params,
        pk,
        &[circuit.clone()],
        &instances,
        &mut rng,
        &mut transcript,
    )?;
    Ok(transcript.finalize())
}

#[cfg(not(target_arch = "wasm32"))]
fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(target_arch = "wasm32")]
fn peak_rss_kib() -> Option<u64> {
    None
}

struct Variant<C: BenchCircuit> {
    category: &'static str,
    case: &'static str,
    variant: &'static str,
    width: u8,
    cache: ShapeCache<C>,
}

impl<C: BenchCircuit> Variant<C> {
    fn new(
        category: &'static str,
        case: &'static str,
        variant: &'static str,
        width: u8,
        circuit: C,
        instance: Vec<Fr>,
    ) -> Self {
        let shape = shape_of(&circuit);
        Self {
            category,
            case,
            variant,
            width,
            cache: ShapeCache {
                circuit,
                instance,
                shape,
            },
        }
    }

    fn min_k(&self) -> u32 {
        self.cache.shape.min_k
    }
}

/// Runs one variant at its minimum k and (optionally) at a common k.
///
/// `bad` is a same-shape circuit with an out-of-range witness; when supplied it
/// is proved with the honest PK and the resulting proof must be rejected when
/// verified against the malicious witness's own instance. That demonstrates
/// that the range constraint, not an instance mismatch, rejects it.
#[allow(clippy::too_many_arguments)]
fn bench_variant<C: BenchCircuit>(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    variant: Variant<C>,
    same_k: u32,
    compare_same_k: bool,
    mock_min: bool,
    bad: Option<(C, Vec<Fr>, &'static str)>,
    failures: &mut Vec<String>,
) {
    let min_k = variant.min_k();
    let seed = 0x40u8.wrapping_add(variant.width).wrapping_add(min_k as u8);
    let mut bad = bad;
    let mut run = |k: u32, is_min_k: bool, mock: bool| {
        let entry = run_at(
            &variant,
            k,
            is_min_k,
            compare_same_k && same_k == k,
            mock,
            seed,
            if is_min_k { bad.take() } else { None },
            cache,
            failures,
        );
        results.push(entry);
    };
    run(min_k, true, mock_min);
    if compare_same_k && same_k != min_k {
        run(same_k, false, false);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_at<C: BenchCircuit>(
    variant: &Variant<C>,
    k: u32,
    is_min_k: bool,
    is_same_k: bool,
    mock_check: bool,
    seed: u8,
    bad: Option<(C, Vec<Fr>, &'static str)>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    failures: &mut Vec<String>,
) -> Entry {
    assert!(k <= MAX_K, "k {k} exceeds MAX_K {MAX_K}");
    let shape = variant.cache.shape;
    let n = 1usize << k;
    let usable_rows = n - (shape.blinding_factors + 1);
    assert!(
        shape.rows <= usable_rows,
        "{} {}: assigned rows {} exceed usable rows {usable_rows} at k={k}",
        variant.case,
        variant.variant,
        shape.rows
    );
    assert!(
        shape.table_rows <= usable_rows,
        "{} {}: table rows {} exceed usable rows {usable_rows} at k={k}",
        variant.case,
        variant.variant,
        shape.table_rows
    );

    let circuit = &variant.cache.circuit;
    let instance = &variant.cache.instance;

    let mock_prover_checked = mock_check;
    let mock_prover_verified = if mock_check {
        match MockProver::run(k, circuit, vec![instance.clone()]) {
            Ok(prover) => prover.verify().is_ok(),
            Err(error) => {
                failures.push(format!(
                    "{} {} k={k}: MockProver::run failed: {error:?}",
                    variant.case, variant.variant
                ));
                false
            }
        }
    } else {
        false
    };
    if mock_check && !mock_prover_verified {
        failures.push(format!(
            "{} {} k={k}: MockProver rejected the honest circuit",
            variant.case, variant.variant
        ));
    }

    let (params, params_ms) = params_for(cache, k);

    eprintln!(
        "[{} {} k={k} rows={}] keygen ...",
        variant.case, variant.variant, shape.rows
    );
    let start = Instant::now();
    let empty = circuit.without_witnesses();
    let vk = keygen_vk(params, &empty).expect("keygen_vk should succeed");
    let pk = keygen_pk(params, vk.clone(), &empty).expect("keygen_pk should succeed");
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut vk_bytes = Vec::new();
    vk.write(&mut vk_bytes, SerdeFormat::Processed)
        .expect("serialize vk");
    let mut pk_bytes = Vec::new();
    pk.write(&mut pk_bytes, SerdeFormat::Processed)
        .expect("serialize pk");

    eprintln!(
        "[{} {} k={k} rows={}] prove ...",
        variant.case, variant.variant, shape.rows
    );
    let start = Instant::now();
    let proof = prove_bytes(params, &pk, circuit, instance, seed).expect("create_proof");
    let prove_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = Instant::now();
    let verified = verify_bytes(params, &vk, &proof, instance);
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !verified {
        failures.push(format!(
            "{} {} k={k}: honest proof did not verify",
            variant.case, variant.variant
        ));
    }

    let mut wrong_instance = instance.clone();
    wrong_instance[0] += Fr::from(1u64);
    let wrong_instance_rejected = !verify_bytes(params, &vk, &proof, &wrong_instance);

    let mut tampered = proof.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let tampered_proof_rejected = !verify_bytes(params, &vk, &tampered, instance);

    let out_of_range = bad.map(|(bad_circuit, bad_instance, label)| {
        let generated = match prove_bytes(params, &pk, &bad_circuit, &bad_instance, seed ^ 0x80) {
            Ok(proof) => {
                let accepted = verify_bytes(params, &vk, &proof, &bad_instance);
                // `generated = true` only when a proof byte string exists; the
                // important bit is that verification rejects it.
                (true, !accepted)
            }
            Err(_) => (false, true),
        };
        (label, generated.0, generated.1)
    });
    if let Some((label, _generated, rejected)) = out_of_range {
        if !rejected {
            failures.push(format!(
                "{} {} k={k}: out-of-range witness ({label}) was accepted",
                variant.case, variant.variant
            ));
        }
    }

    let comparison = if is_min_k && is_same_k {
        "min_k=same_k"
    } else if is_min_k {
        "min_k"
    } else {
        "same_k"
    };

    Entry {
        category: variant.category,
        case: variant.case,
        variant: variant.variant,
        width: variant.width,
        k,
        is_min_k,
        is_same_k,
        comparison,
        shape,
        n,
        usable_rows,
        instance_values: instance.iter().copied().map(fr_hex_be).collect(),
        vk_bytes: vk_bytes.len(),
        vk_envelope_bytes: vk_bytes.len() + KEY_ENVELOPE_OVERHEAD,
        pk_bytes: pk_bytes.len(),
        pk_envelope_bytes: pk_bytes.len() + KEY_ENVELOPE_OVERHEAD,
        proof_bytes: proof.len(),
        proof_envelope_bytes: proof.len() + PROOF_ENVELOPE_OVERHEAD,
        params_ms,
        keygen_ms,
        prove_ms,
        verify_ms,
        verified,
        wrong_instance_rejected,
        tampered_proof_rejected,
        out_of_range,
        mock_prover_checked,
        mock_prover_verified,
        peak_rss_kib: peak_rss_kib(),
    }
}

// ---------------------------------------------------------------------------
// Deterministic inputs
// ---------------------------------------------------------------------------

fn fr_pow2(exp: usize) -> Fr {
    let mut value = Fr::from(1u64);
    for _ in 0..exp {
        value = value + value;
    }
    value
}

fn merkle_paths() -> ([Fr; 2], [[Fr; MERKLE_DEPTH]; 2], [[Fr; MERKLE_DEPTH]; 2]) {
    let leaves = [Fr::from(1_000_001u64), Fr::from(2_000_002u64)];
    let siblings: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
        core::array::from_fn(|index| Fr::from(7_000 + (path * 1_000 + index) as u64))
    });
    let directions: [[Fr; MERKLE_DEPTH]; 2] = core::array::from_fn(|path| {
        core::array::from_fn(|index| Fr::from(((index + path) % 2) as u64))
    });
    (leaves, siblings, directions)
}

fn merkle_roots(
    leaves: [Fr; 2],
    siblings: &[[Fr; MERKLE_DEPTH]; 2],
    directions: &[[Fr; MERKLE_DEPTH]; 2],
) -> [Fr; 2] {
    [
        merkle_root(leaves[0], &siblings[0], &directions[0]).expect("boolean directions"),
        merkle_root(leaves[1], &siblings[1], &directions[1]).expect("boolean directions"),
    ]
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

fn bench_u64_case(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    compare_same_k: bool,
    mock_min: bool,
    failures: &mut Vec<String>,
) {
    let value = Fr::from(0x1234_5678_9abc_def0u64);
    let instance = vec![value];

    let bit = Variant::new(
        "range_only",
        "u64_range",
        "bit",
        0,
        SingleRangeCircuit::<BitMode>::new(64, value),
        instance.clone(),
    );
    let lookup4 = Variant::new(
        "range_only",
        "u64_range",
        "lookup4",
        4,
        SingleRangeCircuit::<Lookup4Mode>::new(64, value),
        instance.clone(),
    );
    let lookup8 = Variant::new(
        "range_only",
        "u64_range",
        "lookup8",
        8,
        SingleRangeCircuit::<Lookup8Mode>::new(64, value),
        instance.clone(),
    );
    let same_k = bit.min_k().max(lookup4.min_k()).max(lookup8.min_k());

    let bad = fr_pow2(64);
    bench_variant(
        results,
        cache,
        bit,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<BitMode>::new(64, bad),
            vec![bad],
            "u64_2_pow_64",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup4,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<Lookup4Mode>::new(64, bad),
            vec![bad],
            "u64_2_pow_64",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup8,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<Lookup8Mode>::new(64, bad),
            vec![bad],
            "u64_2_pow_64",
        )),
        failures,
    );
}

fn bench_u128_case(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    compare_same_k: bool,
    mock_min: bool,
    failures: &mut Vec<String>,
) {
    let value = fr_pow2(100) + Fr::from(12_345u64);
    let instance = vec![value];

    let bit = Variant::new(
        "range_only",
        "u128_range",
        "bit",
        0,
        SingleRangeCircuit::<BitMode>::new(128, value),
        instance.clone(),
    );
    let lookup4 = Variant::new(
        "range_only",
        "u128_range",
        "lookup4",
        4,
        SingleRangeCircuit::<Lookup4Mode>::new(128, value),
        instance.clone(),
    );
    let lookup8 = Variant::new(
        "range_only",
        "u128_range",
        "lookup8",
        8,
        SingleRangeCircuit::<Lookup8Mode>::new(128, value),
        instance.clone(),
    );
    let same_k = bit.min_k().max(lookup4.min_k()).max(lookup8.min_k());

    let bad = fr_pow2(128);
    bench_variant(
        results,
        cache,
        bit,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<BitMode>::new(128, bad),
            vec![bad],
            "u128_2_pow_128",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup4,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<Lookup4Mode>::new(128, bad),
            vec![bad],
            "u128_2_pow_128",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup8,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SingleRangeCircuit::<Lookup8Mode>::new(128, bad),
            vec![bad],
            "u128_2_pow_128",
        )),
        failures,
    );
}

fn bench_u128_composite_case(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    compare_same_k: bool,
    mock_min: bool,
    failures: &mut Vec<String>,
) {
    let a = fr_pow2(100) + Fr::from(7u64);
    let b = Fr::from(987_654_321u64);
    let cond = Fr::from(1u64);
    let instance = vec![a + b, a];

    let bit = Variant::new(
        "composite",
        "u128_add_select",
        "bit",
        0,
        U128CompositeCircuit::<BitMode>::new(a, b, cond),
        instance.clone(),
    );
    let lookup4 = Variant::new(
        "composite",
        "u128_add_select",
        "lookup4",
        4,
        U128CompositeCircuit::<Lookup4Mode>::new(a, b, cond),
        instance.clone(),
    );
    let lookup8 = Variant::new(
        "composite",
        "u128_add_select",
        "lookup8",
        8,
        U128CompositeCircuit::<Lookup8Mode>::new(a, b, cond),
        instance.clone(),
    );
    let same_k = bit.min_k().max(lookup4.min_k()).max(lookup8.min_k());

    let half = fr_pow2(127);
    let bad_instance = vec![fr_pow2(128), half];
    bench_variant(
        results,
        cache,
        bit,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            U128CompositeCircuit::<BitMode>::new(half, half, cond),
            bad_instance.clone(),
            "sum_2_pow_128_overflow",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup4,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            U128CompositeCircuit::<Lookup4Mode>::new(half, half, cond),
            bad_instance.clone(),
            "sum_2_pow_128_overflow",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup8,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            U128CompositeCircuit::<Lookup8Mode>::new(half, half, cond),
            bad_instance,
            "sum_2_pow_128_overflow",
        )),
        failures,
    );
}

fn bench_secret_preimage_case(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    compare_same_k: bool,
    mock_min: bool,
    failures: &mut Vec<String>,
) {
    let limb = fr_pow2(64) + Fr::from(99_999u64);
    let tail = Fr::from(777u64);
    let preimage = vec![limb, tail];
    let instance = vec![hash_output(&preimage), limb];

    let bit = Variant::new(
        "composite",
        "secret_preimage_echo",
        "bit",
        0,
        SecretPreimageCircuit::<BitMode>::new(preimage.clone()),
        instance.clone(),
    );
    let lookup4 = Variant::new(
        "composite",
        "secret_preimage_echo",
        "lookup4",
        4,
        SecretPreimageCircuit::<Lookup4Mode>::new(preimage.clone()),
        instance.clone(),
    );
    let lookup8 = Variant::new(
        "composite",
        "secret_preimage_echo",
        "lookup8",
        8,
        SecretPreimageCircuit::<Lookup8Mode>::new(preimage.clone()),
        instance.clone(),
    );
    let same_k = bit.min_k().max(lookup4.min_k()).max(lookup8.min_k());

    let bad_limb = fr_pow2(128);
    let bad_preimage = vec![bad_limb, tail];
    let bad_instance = vec![hash_output(&bad_preimage), bad_limb];
    bench_variant(
        results,
        cache,
        bit,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SecretPreimageCircuit::<BitMode>::new(bad_preimage.clone()),
            bad_instance.clone(),
            "limb_2_pow_128",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup4,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SecretPreimageCircuit::<Lookup4Mode>::new(bad_preimage.clone()),
            bad_instance.clone(),
            "limb_2_pow_128",
        )),
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup8,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            SecretPreimageCircuit::<Lookup8Mode>::new(bad_preimage),
            bad_instance,
            "limb_2_pow_128",
        )),
        failures,
    );
}

fn bench_two_path_case(
    results: &mut Vec<Entry>,
    cache: &mut BTreeMap<u32, (ParamsIPA<G1Affine>, f64)>,
    compare_same_k: bool,
    mock_min: bool,
    failures: &mut Vec<String>,
) {
    let (leaves, siblings, directions) = merkle_paths();
    let instance = merkle_roots(leaves, &siblings, &directions).to_vec();

    let bit = Variant::new(
        "composite",
        "two_path_packed_merkle",
        "bit",
        0,
        TwoPathPackedMerkleCircuit::<BitMode, MERKLE_DEPTH>::new(leaves, siblings, directions),
        instance.clone(),
    );
    let lookup4 = Variant::new(
        "composite",
        "two_path_packed_merkle",
        "lookup4",
        4,
        TwoPathPackedMerkleCircuit::<Lookup4Mode, MERKLE_DEPTH>::new(leaves, siblings, directions),
        instance.clone(),
    );
    let lookup8 = Variant::new(
        "composite",
        "two_path_packed_merkle",
        "lookup8",
        8,
        TwoPathPackedMerkleCircuit::<Lookup8Mode, MERKLE_DEPTH>::new(leaves, siblings, directions),
        instance.clone(),
    );
    let same_k = bit.min_k().max(lookup4.min_k()).max(lookup8.min_k());

    bench_variant(
        results,
        cache,
        bit,
        same_k,
        compare_same_k,
        mock_min,
        None,
        failures,
    );
    bench_variant(
        results,
        cache,
        lookup4,
        same_k,
        compare_same_k,
        mock_min,
        None,
        failures,
    );

    // One out-of-range leaf negative for the 8-bit lookup variant. The leaf is
    // absorbed into the Merkle root, so the range constraint is part of the
    // public statement.
    let mut bad_leaves = leaves;
    bad_leaves[0] = fr_pow2(128);
    let bad_instance = merkle_roots(bad_leaves, &siblings, &directions).to_vec();
    bench_variant(
        results,
        cache,
        lookup8,
        same_k,
        compare_same_k,
        mock_min,
        Some((
            TwoPathPackedMerkleCircuit::<Lookup8Mode, MERKLE_DEPTH>::new(
                bad_leaves, siblings, directions,
            ),
            bad_instance,
            "leaf_2_pow_128",
        )),
        failures,
    );
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn command_stdout(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|| "unavailable".to_string())
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

fn print_json(results: &[Entry], failures: &[String]) {
    let rustc = command_stdout("rustc", &["--version"]);
    let uname = command_stdout("uname", &["-srm"]);
    let nproc = command_stdout("nproc", &[]);
    let generated_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    println!("{{");
    println!("  \"schema\": \"branch88/halo2-range-lookup-bench-v1\",");
    println!("  \"target\": \"{TARGET}\",");
    println!("  \"generated_unix\": {generated_unix},");
    println!("  \"environment\": {{");
    println!("    \"rustc\": \"{}\",", json_escape(&rustc));
    println!("    \"uname\": \"{}\",", json_escape(&uname));
    println!("    \"nproc\": \"{}\",", json_escape(&nproc));
    println!("    \"profile\": \"release\"");
    println!("  }},");
    println!("  \"profile\": {{");
    println!("    \"implementation\": \"halo2-axiom 0.5.3 (vendored)\",");
    println!("    \"curve\": \"BN254 G1\",");
    println!("    \"scalar_field\": \"BN254 Fr\",");
    println!("    \"pcs\": \"IPA (BGH19)\",");
    println!("    \"transcript\": \"Blake2b\",");
    println!("    \"verification_strategy\": \"SingleStrategy\",");
    println!(
        "    \"range_lookup\": \"opt-in RangeLookupChip, fixed table 0..=2^W-1, W in {{4,8}}, running accumulator a_(i+1)=a_i+d_i*2^(W*i)\""
    );
    println!("  }},");
    println!("  \"scope\": {{");
    println!("    \"application_independent\": true,");
    println!("    \"merkle_depth\": {MERKLE_DEPTH},");
    println!("    \"two_path\": true,");
    println!(
        "    \"description\": \"Synthetic u64/u128 range, u128 add/select, secret preimage echo, and two-path depth-32 packed Poseidon2 Merkle circuits comparing bit, 4-bit lookup and 8-bit lookup range checks. Not an asset/ledger statement. Proving RNG is a fixed test-only seed; production APIs are unchanged.\""
    );
    println!("  }},");
    println!("  \"envelope_overhead\": {{");
    println!("    \"key_bytes\": {KEY_ENVELOPE_OVERHEAD},");
    println!("    \"proof_bytes\": {PROOF_ENVELOPE_OVERHEAD},");
    println!(
        "    \"note\": \"RCH2IPV2/RCH2IPP2 key envelope and RCH2IPF1 proof envelope; these example circuits are not registered circuit ids\""
    );
    println!("  }},");
    println!("  \"limitations\": [");
    println!(
        "    \"Native Linux release build (or the reduced wasm32-wasip1 smoke subset); not Browser or PocketIC.\","
    );
    println!(
        "    \"ICP instruction counts and cycles are not measured by this example and are not derived from native timings.\","
    );
    println!("    \"Timings are a single run on the recorded host and are not medians.\",");
    println!(
        "    \"The two-path packed Merkle circuit assigns 2,432 hash rows, which dominates the range rows, so all three variants have the same minimum k=12; same-k and min-k coincide there.\","
    );
    println!(
        "    \"Proof bytes are raw IPA transcript bytes; envelope bytes add the fixed header lengths recorded above.\","
    );
    println!(
        "    \"MockProver is run at the minimum k on native only (see mock_prover_checked per result).\","
    );
    println!(
        "    \"Peak RSS is the process-wide /proc/self/status VmHWM after the run, not a per-circuit measurement, and is null on wasm.\","
    );
    println!(
        "    \"The 8-bit table has 256 rows, so W=8 needs k>=9 even when the range-check rows themselves are small.\""
    );
    println!("  ],");
    println!("  \"failures\": [");
    for (index, failure) in failures.iter().enumerate() {
        let comma = if index + 1 == failures.len() { "" } else { "," };
        println!("    \"{}\"{comma}", json_escape(failure));
    }
    println!("  ],");
    println!("  \"results\": [");
    for (index, result) in results.iter().enumerate() {
        let comma = if index + 1 == results.len() { "" } else { "," };
        println!("    {{");
        println!("      \"category\": \"{}\",", result.category);
        println!("      \"case\": \"{}\",", result.case);
        println!("      \"variant\": \"{}\",", result.variant);
        println!("      \"width\": {},", result.width);
        println!("      \"k\": {},", result.k);
        println!("      \"is_min_k\": {},", result.is_min_k);
        println!("      \"is_same_k\": {},", result.is_same_k);
        println!("      \"comparison\": \"{}\",", result.comparison);
        println!("      \"rows\": {},", result.shape.rows);
        println!("      \"table_rows\": {},", result.shape.table_rows);
        println!("      \"n\": {},", result.n);
        println!("      \"usable_rows\": {},", result.usable_rows);
        print!("      \"instance_values\": [");
        for (value_index, value) in result.instance_values.iter().enumerate() {
            if value_index > 0 {
                print!(", ");
            }
            print!("\"{value}\"");
        }
        println!("],");
        println!(
            "      \"rows_used_fraction\": {:.6},",
            result.shape.rows as f64 / result.usable_rows as f64
        );
        println!("      \"minimum_k_derived\": {},", result.shape.min_k);
        println!("      \"n_at_min_k\": {},", result.shape.n_at_min_k);
        println!(
            "      \"usable_rows_at_min_k\": {},",
            result.shape.usable_rows_at_min_k
        );
        println!(
            "      \"blinding_factors\": {},",
            result.shape.blinding_factors
        );
        println!("      \"minimum_rows\": {},", result.shape.minimum_rows);
        println!("      \"advice_columns\": {},", result.shape.advice_columns);
        println!("      \"fixed_columns\": {},", result.shape.fixed_columns);
        println!(
            "      \"equality_columns\": {},",
            result.shape.equality_columns
        );
        println!(
            "      \"instance_columns\": {},",
            result.shape.instance_columns
        );
        println!("      \"selectors\": {},", result.shape.selectors);
        println!(
            "      \"lookup_arguments\": {},",
            result.shape.lookup_arguments
        );
        println!("      \"gate_degree\": {},", result.shape.gate_degree);
        println!("      \"vk_bytes\": {},", result.vk_bytes);
        println!("      \"vk_envelope_bytes\": {},", result.vk_envelope_bytes);
        println!("      \"pk_bytes\": {},", result.pk_bytes);
        println!("      \"pk_envelope_bytes\": {},", result.pk_envelope_bytes);
        println!("      \"proof_bytes\": {},", result.proof_bytes);
        println!(
            "      \"proof_envelope_bytes\": {},",
            result.proof_envelope_bytes
        );
        println!("      \"params_ms\": {:.3},", result.params_ms);
        println!("      \"keygen_ms\": {:.3},", result.keygen_ms);
        println!("      \"prove_ms\": {:.3},", result.prove_ms);
        println!("      \"verify_ms\": {:.3},", result.verify_ms);
        println!("      \"verified\": {},", result.verified);
        println!(
            "      \"wrong_instance_rejected\": {},",
            result.wrong_instance_rejected
        );
        println!(
            "      \"tampered_proof_rejected\": {},",
            result.tampered_proof_rejected
        );
        match result.out_of_range {
            Some((label, generated, rejected)) => {
                println!(
                    "      \"out_of_range\": {{\"label\":\"{label}\",\"proof_generated\":{generated},\"rejected\":{rejected}}},"
                );
            }
            None => {
                println!("      \"out_of_range\": null,");
            }
        }
        println!(
            "      \"mock_prover_checked\": {},",
            result.mock_prover_checked
        );
        println!(
            "      \"mock_prover_verified\": {},",
            result.mock_prover_verified
        );
        match result.peak_rss_kib {
            Some(kib) => println!("      \"peak_rss_kib\": {kib}"),
            None => println!("      \"peak_rss_kib\": null"),
        }
        println!("    }}{comma}");
    }
    println!("  ]");
    println!("}}");
}

fn print_human_table(results: &[Entry]) {
    eprintln!(
        "{:<24} {:<10} {:>3} {:>6} {:>4} {:>6} {:>6} {:>8} {:>9} {:>8} {:>8} {:>8} {:>7}",
        "case",
        "variant",
        "k",
        "rows",
        "cmp",
        "tbl",
        "adv",
        "eq",
        "vk_B",
        "pk_B",
        "proof_B",
        "prove_ms",
        "verify_ms"
    );
    for result in results {
        eprintln!(
            "{:<24} {:<10} {:>3} {:>6} {:>4} {:>6} {:>6} {:>8} {:>9} {:>8} {:>8} {:>8.1} {:>8.1}",
            result.case,
            result.variant,
            result.k,
            result.shape.rows,
            if result.comparison == "same_k" {
                "same"
            } else {
                "min"
            },
            result.shape.table_rows,
            result.shape.advice_columns,
            result.shape.equality_columns,
            result.vk_envelope_bytes,
            result.pk_envelope_bytes,
            result.proof_envelope_bytes,
            result.prove_ms,
            result.verify_ms,
        );
    }
}

fn main() {
    let full = !cfg!(target_os = "wasi");
    let mut results: Vec<Entry> = Vec::new();
    let mut cache: BTreeMap<u32, (ParamsIPA<G1Affine>, f64)> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    // The wasm build is a reduced smoke subset; the native build measures all
    // five required circuits at minimum k and (where they differ) common k.
    bench_u64_case(&mut results, &mut cache, full, full, &mut failures);
    if full {
        bench_u128_case(&mut results, &mut cache, full, full, &mut failures);
        bench_u128_composite_case(&mut results, &mut cache, full, full, &mut failures);
        bench_secret_preimage_case(&mut results, &mut cache, full, full, &mut failures);
        bench_two_path_case(&mut results, &mut cache, full, full, &mut failures);
    }

    print_human_table(&results);
    print_json(&results, &failures);

    if !failures.is_empty() {
        eprintln!("halo2 range lookup benchmark failures:");
        for failure in &failures {
            eprintln!("  - {failure}");
        }
        std::process::exit(1);
    }
    eprintln!("halo2 range lookup benchmark: ok");
}
