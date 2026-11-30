#![no_std]
#![forbid(unsafe_code)]
//! Equality for fixed-length cryptographic values.

use subtle::ConstantTimeEq;

/// Compare byte strings using the provider's constant-time operation.
///
/// Lengths are public. Equal-length inputs use a comparison that examines every
/// byte. The returned boolean reveals equality.
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatches_at_every_position_and_unequal_lengths() {
        let tag = [0x42; 32];
        assert!(ct_eq(&tag, &tag));
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(&tag, &tag[..31]));
        for offset in 0..tag.len() {
            let mut changed = tag;
            changed[offset] ^= 1;
            assert!(!ct_eq(&tag, &changed));
        }
    }
}
