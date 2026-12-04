//! Reusable C ABI helpers for statically approved application AIRs.
//!
//! The library does not know application AIR symbols. An external crate owns
//! the exported `rustcrypto_<app>_*` entry points and dispatches its fixed
//! registry to these generic helpers. Every helper validates pointers and
//! lengths before creating a Rust slice, never returns Rust-owned memory, and
//! keeps the caller's output buffer unchanged on failure.
//!
//! The C ABI contract matches [`super::ffi`]: NULL with a zero length is the
//! empty input, NULL with a non-zero length is rejected, and `written` is set
//! only after a successful copy. Address validity remains the caller's
//! contract; this layer only checks arithmetic, nullability and overlap.
//!
//! External crates can either call the `*_entry` helpers directly or use
//! [`application_air_dispatch!`] to turn one fixed `(air_id, revision) -> type`
//! table into the operation-specific match. The exported symbol names and
//! signatures stay app-owned; only the repetitive dispatch body is generated.

use core::ffi::c_int;
use core::slice;

#[cfg(not(feature = "plonky3-verify-only"))]
use super::application::prove;
use super::application::{ApprovedAir, verify};
use super::application_hash::{MAX_MESSAGE_FIELDS, merkle_compress_bytes, sponge_bytes};

use crate::{
    RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT, RUSTCRYPTO_ERR_INVALID_LENGTH,
    RUSTCRYPTO_ERR_INVALID_PARAMETER, RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA,
    RUSTCRYPTO_ERR_NULL_OUTPUT, RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT, RUSTCRYPTO_ERR_PANIC, RUSTCRYPTO_OK,
};

pub fn guard<F: FnOnce() -> c_int>(f: F) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => RUSTCRYPTO_ERR_PANIC,
    }
}

/// Returns true when the half-open byte ranges overlap. Null pointers with a
/// zero length never overlap. Both range ends are checked for overflow.
fn overlaps(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = (a as usize).checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = (b as usize).checked_add(b_len) else {
        return true;
    };
    (a as usize) < b_end && (b as usize) < a_end
}

/// Borrows an input buffer after checking the limit, nullability, overlap with
/// the caller output and with the `written` out-parameter, and address
/// arithmetic. The overlap checks run before any write to `written`.
#[allow(clippy::too_many_arguments)]
unsafe fn input<'a>(
    ptr: *const u8,
    len: usize,
    limit: usize,
    output: *mut u8,
    output_capacity: usize,
    written: *const usize,
) -> Result<&'a [u8], c_int> {
    if len > limit {
        return Err(RUSTCRYPTO_ERR_INVALID_LENGTH);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA);
    }
    if (ptr as usize).checked_add(len).is_none() {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    if overlaps(ptr, len, output.cast_const(), output_capacity)
        || (!written.is_null()
            && overlaps(
                ptr,
                len,
                written.cast::<u8>(),
                core::mem::size_of::<usize>(),
            ))
    {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

fn require_written(written: *mut usize) -> Result<(), c_int> {
    if written.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_OUTPUT);
    }
    Ok(())
}

fn check_written(written: *mut usize) -> Result<(), c_int> {
    require_written(written)?;
    unsafe { *written = 0 };
    Ok(())
}

/// Write `bytes` into the caller buffer. The output must be non-null, large
/// enough, and disjoint from `written`.
unsafe fn write_output(
    bytes: &[u8],
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> Result<(), c_int> {
    if output.is_null() {
        return Err(RUSTCRYPTO_ERR_NULL_OUTPUT);
    }
    if bytes.len() > capacity {
        return Err(RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT);
    }
    if overlaps(
        output.cast_const(),
        capacity,
        written.cast::<u8>(),
        core::mem::size_of::<usize>(),
    ) {
        return Err(RUSTCRYPTO_ERR_INVALID_PARAMETER);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        *written = bytes.len();
    }
    Ok(())
}

/// Write the canonical descriptor manifest for `A` into the caller buffer.
///
/// The length query is true: a short buffer returns
/// `RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT` and leaves `written` at zero, so the
/// caller cannot use this to run a prover.
pub unsafe fn inspect_entry<A: ApprovedAir>(
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    guard(|| {
        if check_written(written).is_err() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let Ok(descriptor) = super::application::inspect::<A>() else {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        };
        let Ok(manifest) = descriptor.manifest() else {
            return RUSTCRYPTO_ERR_INVALID_PARAMETER;
        };
        match unsafe { write_output(&manifest, output, capacity, written) } {
            Ok(()) => RUSTCRYPTO_OK,
            Err(code) => code,
        }
    })
}

/// Verify a proof envelope against independently constructed expected values.
pub unsafe fn verify_entry<A: ApprovedAir>(
    proof: *const u8,
    proof_len: usize,
    expected: *const u8,
    expected_len: usize,
) -> c_int {
    guard(|| {
        let descriptor = A::descriptor();
        let proof = match unsafe {
            input(
                proof,
                proof_len,
                descriptor.limits.max_proof_bytes as usize,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let expected = match unsafe {
            input(
                expected,
                expected_len,
                descriptor.limits.public_bytes as usize,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        match verify::<A>(proof, expected) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Structural validation only. This never reports cryptographic success.
pub unsafe fn validate_proof_entry<A: ApprovedAir>(proof: *const u8, proof_len: usize) -> c_int {
    guard(|| {
        let descriptor = A::descriptor();
        let proof = match unsafe {
            input(
                proof,
                proof_len,
                descriptor.limits.max_proof_bytes as usize,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        match super::application::validate_proof::<A>(proof) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Structural public-value validation. This never reports cryptographic
/// success.
pub unsafe fn validate_public_entry<A: ApprovedAir>(expected: *const u8, expected_len: usize) -> c_int {
    guard(|| {
        let descriptor = A::descriptor();
        let expected = match unsafe {
            input(
                expected,
                expected_len,
                descriptor.limits.public_bytes as usize,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        match super::application::validate_public::<A>(expected) {
            Ok(()) => RUSTCRYPTO_OK,
            Err(error) => error.status(),
        }
    })
}

/// Prove a registered statement. Entropy comes from the OS; the witness is
/// zeroized before the temporary trace is released.
#[cfg(not(feature = "plonky3-verify-only"))]
pub unsafe fn prove_entry<A: super::application::ProverAir>(
    witness: *const u8,
    witness_len: usize,
    expected: *const u8,
    expected_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    guard(|| {
        if require_written(written).is_err() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let descriptor = A::descriptor();
        let witness = match unsafe {
            input(
                witness,
                witness_len,
                descriptor.limits.witness_bytes as usize,
                output,
                capacity,
                written,
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let expected = match unsafe {
            input(
                expected,
                expected_len,
                descriptor.limits.public_bytes as usize,
                output,
                capacity,
                written,
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let _ = check_written(written);
        let proof = match prove::<A>(witness, expected) {
            Ok(value) => value,
            Err(error) => return error.status(),
        };
        match unsafe { write_output(&proof, output, capacity, written) } {
            Ok(()) => RUSTCRYPTO_OK,
            Err(code) => code,
        }
    })
}

/// Maximum proof envelope length declared by `A`'s descriptor.
///
/// This is the same limit the verify/validate/prove helpers enforce before
/// decoding, so an app registry can derive its `max_proof_len` export from the
/// registered descriptors instead of repeating the constant.
pub fn max_proof_bytes<A: ApprovedAir>() -> usize {
    A::descriptor().limits.max_proof_bytes as usize
}

/// Generate the dispatch body for one application C ABI operation from a fixed
/// `(air_id, revision) -> AIR type` table.
///
/// The macro is intended to be used inside an app-owned `extern "C"` function.
/// It does not export symbols itself and does not change any helper guard. As
/// with the `*_entry` helpers, the caller is responsible for passing valid
/// pointers; this layer checks only the documented null/length/overlap rules.
/// An unknown `(air, revision)` pair returns
/// [`RUSTCRYPTO_ERR_INVALID_PARAMETER`](crate::RUSTCRYPTO_ERR_INVALID_PARAMETER)
/// before any decoding; for `inspect`, `written` is set to zero first, matching
/// the original hand-written dispatcher.
///
/// Supported operation forms:
///
/// ```ignore
/// application_air_dispatch!(air, revision, { (3, 1) => DepositLike, (4, 1) => Spend },
///     inspect(output, capacity, written));
/// application_air_dispatch!(air, revision, { ... },
///     verify(proof, proof_len, expected, expected_len));
/// application_air_dispatch!(air, revision, { ... },
///     proof_validate(proof, proof_len));
/// application_air_dispatch!(air, revision, { ... },
///     public_values_validate(expected, expected_len));
/// ```
///
/// The `prove` form is only usable when the library was built without
/// `plonky3-verify-only`; in a verify-only build the referenced
/// [`prove_entry`] symbol does not exist, so using the arm fails to compile.
/// The app still decides where to place `#[cfg(not(feature = "verify-only"))]`
/// around its exported `prove` function.
///
/// # Example
///
/// ```ignore
/// use rust_crypto_ffi::plonky3::application_ffi;
///
/// #[unsafe(no_mangle)]
/// pub unsafe extern "C" fn app_verify(
///     air: u32,
///     revision: u32,
///     proof: *const u8,
///     proof_len: usize,
///     expected: *const u8,
///     expected_len: usize,
/// ) -> core::ffi::c_int {
///     rust_crypto_ffi::application_air_dispatch!(
///         air,
///         revision,
///         { (3, 1) => DepositLike, (4, 1) => Spend },
///         verify(proof, proof_len, expected, expected_len)
///     )
/// }
/// ```
#[macro_export]
macro_rules! application_air_dispatch {
    (
        $air:expr,
        $revision:expr,
        { $(($id:pat, $rev:pat) => $air_ty:ty),+ $(,)? },
        inspect($output:expr, $capacity:expr, $written:expr $(,)?)
    ) => {{
        match ($air, $revision) {
            $(($id, $rev) => unsafe {
                $crate::plonky3::application_ffi::inspect_entry::<$air_ty>(
                    $output,
                    $capacity,
                    $written,
                )
            },)+
            _ => {
                // Accept both a raw pointer and `&mut usize` from the caller;
                // a null pointer is never dereferenced.
                let written = $written as *mut usize;
                if !written.is_null() {
                    unsafe { *written = 0 };
                }
                $crate::RUSTCRYPTO_ERR_INVALID_PARAMETER
            }
        }
    }};
    (
        $air:expr,
        $revision:expr,
        { $(($id:pat, $rev:pat) => $air_ty:ty),+ $(,)? },
        verify($proof:expr, $proof_len:expr, $expected:expr, $expected_len:expr $(,)?)
    ) => {{
        match ($air, $revision) {
            $(($id, $rev) => unsafe {
                $crate::plonky3::application_ffi::verify_entry::<$air_ty>(
                    $proof,
                    $proof_len,
                    $expected,
                    $expected_len,
                )
            },)+
            _ => $crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
        }
    }};
    (
        $air:expr,
        $revision:expr,
        { $(($id:pat, $rev:pat) => $air_ty:ty),+ $(,)? },
        proof_validate($proof:expr, $proof_len:expr $(,)?)
    ) => {{
        match ($air, $revision) {
            $(($id, $rev) => unsafe {
                $crate::plonky3::application_ffi::validate_proof_entry::<$air_ty>(
                    $proof,
                    $proof_len,
                )
            },)+
            _ => $crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
        }
    }};
    (
        $air:expr,
        $revision:expr,
        { $(($id:pat, $rev:pat) => $air_ty:ty),+ $(,)? },
        public_values_validate($expected:expr, $expected_len:expr $(,)?)
    ) => {{
        match ($air, $revision) {
            $(($id, $rev) => unsafe {
                $crate::plonky3::application_ffi::validate_public_entry::<$air_ty>(
                    $expected,
                    $expected_len,
                )
            },)+
            _ => $crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
        }
    }};
    (
        $air:expr,
        $revision:expr,
        { $(($id:pat, $rev:pat) => $air_ty:ty),+ $(,)? },
        prove(
            $witness:expr,
            $witness_len:expr,
            $expected:expr,
            $expected_len:expr,
            $output:expr,
            $capacity:expr,
            $written:expr $(,)?
        )
    ) => {{
        match ($air, $revision) {
            $(($id, $rev) => unsafe {
                $crate::plonky3::application_ffi::prove_entry::<$air_ty>(
                    $witness,
                    $witness_len,
                    $expected,
                    $expected_len,
                    $output,
                    $capacity,
                    $written,
                )
            },)+
            _ => $crate::RUSTCRYPTO_ERR_INVALID_PARAMETER,
        }
    }};
}

/// Maximum sponge message length in canonical bytes.
pub const MAX_SPONGE_BYTES: usize = MAX_MESSAGE_FIELDS * 8;

/// Compute a canonical application sponge digest over little-endian
/// Goldilocks elements.
pub unsafe fn sponge_entry(
    domain: u32,
    message: *const u8,
    message_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    guard(|| {
        if require_written(written).is_err() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let message = match unsafe {
            input(
                message,
                message_len,
                MAX_SPONGE_BYTES,
                output,
                capacity,
                written,
            )
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let _ = check_written(written);
        if message.len() % 8 != 0 {
            return RUSTCRYPTO_ERR_INVALID_LENGTH;
        }
        let Some(digest) = sponge_bytes(domain, message) else {
            return RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT;
        };
        match unsafe { write_output(&digest, output, capacity, written) } {
            Ok(()) => RUSTCRYPTO_OK,
            Err(code) => code,
        }
    })
}

/// Ordered binary Merkle compression over two canonical four-field digests.
pub unsafe fn merkle_entry(
    left: *const u8,
    left_len: usize,
    right: *const u8,
    right_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> c_int {
    guard(|| {
        if require_written(written).is_err() {
            return RUSTCRYPTO_ERR_NULL_OUTPUT;
        }
        let left = match unsafe {
            input(left, left_len, 32, output, capacity, written)
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let right = match unsafe {
            input(right, right_len, 32, output, capacity, written)
        } {
            Ok(value) => value,
            Err(code) => return code,
        };
        let _ = check_written(written);
        let Some(digest) = merkle_compress_bytes(left, right) else {
            return RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT;
        };
        match unsafe { write_output(&digest, output, capacity, written) } {
            Ok(()) => RUSTCRYPTO_OK,
            Err(code) => code,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::config::Val;
    use crate::plonky3::descriptor::{
        APPLICATION_PROFILE_ID, APPLICATION_PROFILE_REVISION, AirDescriptor, AirLimits, AirShape,
        SchemaField, ValueEncoding,
    };
    use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};

    const ROWS: u32 = 128;

    static DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 91,
        air_revision: 1,
        source_digest: [1; 32],
        layout_digest: [2; 32],
        dependency_digest: [3; 32],
        context_digest: [4; 32],
        public_schema: &[SchemaField {
            name: "square",
            encoding: ValueEncoding::Field,
        }],
        witness_schema: &[SchemaField {
            name: "root",
            encoding: ValueEncoding::Field,
        }],
        shape: AirShape {
            trace_rows: ROWS,
            committed_degree_bits: 8,
            trace_width: 1,
            public_count: 1,
            max_constraint_degree: 2,
            constraint_count_bound: 1,
            quotient_chunks: 4,
            next_row_columns: &[],
        },
        limits: AirLimits {
            witness_bytes: 8,
            public_bytes: 70,
            max_proof_bytes: 1 << 20,
            max_decode_alloc_bytes: 1 << 20,
        },
    };

    struct Square;
    struct SquareAir;

    impl BaseAir<Val> for SquareAir {
        fn width(&self) -> usize {
            1
        }
        fn num_public_values(&self) -> usize {
            1
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            Vec::new()
        }
    }

    impl<AB: AirBuilder<F = Val>> Air<AB> for SquareAir {
        fn eval(&self, builder: &mut AB) {
            let root = builder.main().current_slice()[0];
            let expected = builder.public_values()[0];
            builder.assert_eq(root * root, expected);
        }
    }

    impl ApprovedAir for Square {
        type Air = SquareAir;
        fn descriptor() -> &'static AirDescriptor {
            &DESCRIPTOR
        }
        fn air() -> SquareAir {
            SquareAir
        }
    }

    static SECOND_DESCRIPTOR: AirDescriptor = AirDescriptor {
        air_id: 92,
        ..DESCRIPTOR
    };

    struct SecondSquare;

    impl ApprovedAir for SecondSquare {
        type Air = SquareAir;
        fn descriptor() -> &'static AirDescriptor {
            &SECOND_DESCRIPTOR
        }
        fn air() -> SquareAir {
            SquareAir
        }
    }

    #[cfg(not(feature = "plonky3-verify-only"))]
    impl crate::plonky3::application::ProverAir for Square {
        type Witness = u64;

        fn decode_witness(bytes: &[u8]) -> Result<Self::Witness, crate::plonky3::registry::P3Error> {
            use crate::plonky3::registry::P3Error;
            bytes
                .try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| P3Error::InvalidLength)
        }

        fn build_trace(
            witness: &Self::Witness,
            _: &[Val],
        ) -> Result<p3_matrix::dense::RowMajorMatrix<Val>, crate::plonky3::registry::P3Error> {
            Ok(p3_matrix::dense::RowMajorMatrix::new(
                vec![Val::new(*witness); ROWS as usize],
                1,
            ))
        }
    }

    /// The registry is declared once for the tests; each operation reuses it.
    macro_rules! test_dispatch {
        ($air:expr, $revision:expr, $operation:ident($($argument:expr),* $(,)?)) => {
            crate::application_air_dispatch!(
                $air,
                $revision,
                {
                    (91, 1) => Square,
                    (92, 1) => SecondSquare,
                },
                $operation($($argument),*)
            )
        };
    }

    // The `prove` arm resolves only when the prover helper is compiled in.
    #[cfg(not(feature = "plonky3-verify-only"))]
    const _: unsafe fn(
        *const u8,
        usize,
        *const u8,
        usize,
        *mut u8,
        usize,
        *mut usize,
    ) -> c_int = crate::plonky3::application_ffi::prove_entry::<Square>;

    #[test]
    fn macro_routes_known_pairs_and_rejects_unknown_pairs() {
        let mut written = 7usize;
        assert_eq!(
            test_dispatch!(91, 1, inspect(core::ptr::null_mut(), 0, &mut written)),
            RUSTCRYPTO_ERR_NULL_OUTPUT
        );
        assert_eq!(written, 0);

        let mut buffer = vec![0u8; 4096];
        assert_eq!(
            test_dispatch!(
                92,
                1,
                inspect(buffer.as_mut_ptr(), buffer.len(), &mut written)
            ),
            RUSTCRYPTO_OK
        );
        assert!(written > 0);
        assert_eq!(&buffer[..8], b"RCP3AIR2");

        written = 7;
        assert_eq!(
            test_dispatch!(
                0,
                1,
                inspect(buffer.as_mut_ptr(), buffer.len(), &mut written)
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(written, 0);
        // An unknown pair with a null `written` must not dereference it.
        assert_eq!(
            test_dispatch!(0, 1, inspect(core::ptr::null_mut(), 0, core::ptr::null_mut())),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );

        assert_eq!(
            test_dispatch!(
                91,
                1,
                verify(core::ptr::null(), 1, core::ptr::null(), 0)
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            test_dispatch!(0, 1, verify(core::ptr::null(), 0, core::ptr::null(), 0)),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            test_dispatch!(91, 1, proof_validate(core::ptr::null(), 0)),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(
            test_dispatch!(0, 1, proof_validate(core::ptr::null(), 0)),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
        assert_eq!(
            test_dispatch!(91, 1, public_values_validate(core::ptr::null(), 0)),
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(
            test_dispatch!(0, 1, public_values_validate(core::ptr::null(), 0)),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    #[test]
    fn max_proof_bytes_comes_from_the_descriptor() {
        assert_eq!(max_proof_bytes::<Square>(), 1 << 20);
        assert_eq!(
            max_proof_bytes::<Square>(),
            Square::descriptor().limits.max_proof_bytes as usize
        );
    }

    #[cfg(not(feature = "plonky3-verify-only"))]
    #[test]
    fn macro_prove_arm_is_usable_in_prover_builds() {
        let mut written = 0usize;
        assert_eq!(
            crate::application_air_dispatch!(
                91,
                1,
                { (91, 1) => Square },
                prove(
                    core::ptr::null(),
                    1,
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &mut written,
                )
            ),
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            crate::application_air_dispatch!(
                0,
                1,
                { (91, 1) => Square },
                prove(
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &mut written,
                )
            ),
            RUSTCRYPTO_ERR_INVALID_PARAMETER
        );
    }

    #[test]
    fn inspect_requires_a_sufficient_buffer_and_does_not_run_the_prover() {
        let mut written = 7usize;
        let mut short = [0u8; 4];
        assert_eq!(
            unsafe { inspect_entry::<Square>(short.as_mut_ptr(), short.len(), &mut written) },
            RUSTCRYPTO_ERR_OUTPUT_TOO_SHORT
        );
        assert_eq!(written, 0);
        let mut buffer = vec![0u8; 4096];
        assert_eq!(
            unsafe { inspect_entry::<Square>(buffer.as_mut_ptr(), buffer.len(), &mut written) },
            RUSTCRYPTO_OK
        );
        assert!(written > 0);
        assert_eq!(&buffer[..8], b"RCP3AIR2");
        // `inspect_entry` exports the descriptor manifest, whose profile
        // identity must match the current application constants.
        assert_eq!(
            u32::from_le_bytes(buffer[8..12].try_into().unwrap()),
            APPLICATION_PROFILE_ID
        );
        assert_eq!(
            u32::from_le_bytes(buffer[12..16].try_into().unwrap()),
            APPLICATION_PROFILE_REVISION
        );
    }

    #[test]
    fn verify_rejects_null_and_nonzero_length_before_verification() {
        assert_eq!(
            unsafe { verify_entry::<Square>(core::ptr::null(), 1, core::ptr::null(), 0) },
            RUSTCRYPTO_ERR_NULL_INPUT_WITH_DATA
        );
        assert_eq!(
            unsafe { verify_entry::<Square>(core::ptr::null(), 2 << 20, core::ptr::null(), 0) },
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
        assert_eq!(
            unsafe { verify_entry::<Square>(core::ptr::null(), 0, core::ptr::null(), 0) },
            RUSTCRYPTO_ERR_INVALID_LENGTH
        );
    }

    #[test]
    fn overlapping_and_overflowing_buffers_are_rejected() {
        let mut buffer = [0u8; 64];
        let buffer_ptr = buffer.as_mut_ptr();
        // `written` points inside the output range.
        assert_eq!(
            unsafe {
                write_output(&[1, 2, 3], buffer_ptr, buffer.len(), buffer_ptr.add(32).cast())
            },
            Err(RUSTCRYPTO_ERR_INVALID_PARAMETER)
        );
        // Explicitly overlapping input and output.
        let mut region = [0u8; 64];
        let ptr = region.as_mut_ptr();
        assert_eq!(
            unsafe { input(ptr, 16, 1024, ptr.add(8), 16, core::ptr::null()) },
            Err(RUSTCRYPTO_ERR_INVALID_PARAMETER)
        );
        // Address arithmetic overflow is rejected rather than wrapped.
        assert!(
            unsafe {
                input(
                    usize::MAX as *const u8,
                    2,
                    4096,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null(),
                )
            }.is_err()
        );
        // An input that aliases the `written` out-parameter is rejected before
        // the helper writes zero to it.
        assert_eq!(
            unsafe {
                input(
                    ptr,
                    8,
                    1024,
                    core::ptr::null_mut(),
                    0,
                    ptr.cast::<usize>(),
                )
            },
            Err(RUSTCRYPTO_ERR_INVALID_PARAMETER)
        );
    }

    #[test]
    fn sponge_and_merkle_report_canonical_digests() {
        let message = [0u8; 16];
        let mut digest = [0u8; 32];
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                sponge_entry(
                    7,
                    message.as_ptr(),
                    message.len(),
                    digest.as_mut_ptr(),
                    digest.len(),
                    &mut written,
                )
            },
            RUSTCRYPTO_OK
        );
        assert_eq!(written, 32);

        let left = [0u8; 32];
        let right = [1u8; 32];
        let mut root = [0u8; 32];
        let mut root_len = 0usize;
        assert_eq!(
            unsafe {
                merkle_entry(
                    left.as_ptr(),
                    left.len(),
                    right.as_ptr(),
                    right.len(),
                    root.as_mut_ptr(),
                    root.len(),
                    &mut root_len,
                )
            },
            RUSTCRYPTO_OK
        );
        assert_eq!(root_len, 32);
        assert_ne!(root, digest);

        // Noncanonical digest limbs are rejected.
        let invalid = [0xffu8; 32];
        assert_eq!(
            unsafe {
                merkle_entry(
                    invalid.as_ptr(),
                    invalid.len(),
                    right.as_ptr(),
                    right.len(),
                    root.as_mut_ptr(),
                    root.len(),
                    &mut root_len,
                )
            },
            RUSTCRYPTO_ERR_INVALID_FIELD_ELEMENT
        );
    }
}
