//! Bento `Pod` layout/embedding PoC for Udon Pasta values.
//!
//! This is **not** a VK/PK artifact format and does not serialize a proof key.
//! It checks that Udon field values can be viewed as their exact little-endian
//! stored limbs, embedded in aligned static storage, and reconstructed without
//! a byte-string decode. Upstream's canonical protocol encoding remains
//! `Fp::to_bytes`/`from_bytes`.
use zakura_bento::{AlignedBytes, bytes_of, bytes_of_slice};
use zakura_udon::field::{Fp, Reduced};

static ZERO_BYTES: AlignedBytes<32> = AlignedBytes([0u8; 32]);

fn limbs_from_bytes(bytes: &[u8]) -> [u64; 4] {
    assert_eq!(bytes.len(), 32);
    let mut limbs = [0u64; 4];
    for (index, limb) in limbs.iter_mut().enumerate() {
        let start = index * 8;
        *limb = u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap());
    }
    limbs
}

fn main() {
    let seven: Fp = Fp::from_u64(7);
    let nine: Fp = Fp::from_u64(9);
    let value: Fp<Reduced> = seven.mul(&nine).reduce();
    let bytes = bytes_of(&value);
    assert_eq!(bytes.len(), 32, "Bento Pod size for Udon Fp");

    let restored: Fp = Fp::from_montgomery_limbs(limbs_from_bytes(bytes));
    assert_eq!(restored.reduce(), value, "Pod bytes roundtrip");

    let one: Fp = <Fp>::ONE;
    let values = [value, value.add(&one).reduce()];
    let slice_bytes = bytes_of_slice(&values);
    assert_eq!(slice_bytes.len(), 64);
    assert_eq!(&slice_bytes[..32], bytes);

    let zero: &Fp = ZERO_BYTES.as_value();
    assert_eq!(zero.reduce(), <Fp>::ZERO.reduce());

    // The Pod layout contract is also enforced by bytes_of/as_value above.
    println!("Bento Pod PoC: 32-byte stored Fp, aligned static embed, slice view OK");
}
