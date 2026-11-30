#![no_std]
#![forbid(unsafe_code)]

//! secp256k1 ECDSA public-key recovery over a caller-supplied 32-byte digest.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

pub const DIGEST_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;
pub const PUBLIC_KEY_BYTES: usize = 65;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRecoveryId,
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidRecoveryId => "secp256k1 recovery ID must be 0 through 3",
            Self::InvalidSignature => "invalid secp256k1 ECDSA signature",
        })
    }
}

impl core::error::Error for Error {}

/// Recover an uncompressed SEC 1 public key from the digest and a big-endian `r || s` signature.
///
/// In `recovery_id`, bit 0 selects the parity of the ephemeral point's y coordinate.
/// Bit 1 selects the x coordinate `r + n` (rather than `r`), where `n` is the group order.
/// Compare the recovered key to a trusted public key before accepting a signer identity.
pub fn recover(
    digest: &[u8; DIGEST_BYTES],
    signature: &[u8; SIGNATURE_BYTES],
    recovery_id: u8,
) -> Result<[u8; PUBLIC_KEY_BYTES], Error> {
    let recovery_id = RecoveryId::from_byte(recovery_id).ok_or(Error::InvalidRecoveryId)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
    // k256 verifies the low-S representative. Negating s and the ephemeral
    // point preserves their product, so flip y parity and keep the x flag.
    let (signature, recovery_id) = match signature.normalize_s() {
        Some(normalized) => (
            normalized,
            RecoveryId::new(!recovery_id.is_y_odd(), recovery_id.is_x_reduced()),
        ),
        None => (signature, recovery_id),
    };
    let key = VerifyingKey::recover_from_prehash(digest, &signature, recovery_id)
        .map_err(|_| Error::InvalidSignature)?;
    let point = key.to_encoded_point(false);
    let mut public_key = [0; PUBLIC_KEY_BYTES];
    public_key.copy_from_slice(point.as_bytes());
    Ok(public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), 2 * N);
        core::array::from_fn(|index| {
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap()
        })
    }

    // RustCrypto k256 0.13.4 ECDSA recovery documentation vector.
    fn fixture() -> ([u8; 32], [u8; 64], [u8; 65]) {
        let digest = abc_keccak_256::digest_parts(&[b"example message"]);
        let signature = hex(concat!(
            "46c05b6368a44b8810d79859441d819b8e7cdc8bfd371e35c53196f4bcacdb51",
            "35c7facce2a97b95eacba8a586d87b7958aaf8368ab29cee481f76e871dbd9cb",
        ));
        let key = VerifyingKey::from_sec1_bytes(&hex::<33>(
            "0200866db99873b09fc2fb1e3ba549b156e96d1a567e3284f5f0e859a83320cb8b",
        ))
        .unwrap();
        (
            digest,
            signature,
            key.to_encoded_point(false).as_bytes().try_into().unwrap(),
        )
    }

    #[test]
    fn recovers_published_key_with_matching_parity() {
        let (digest, signature, key) = fixture();
        assert_eq!(recover(&digest, &signature, 1), Ok(key));
        assert_ne!(recover(&digest, &signature, 0).unwrap(), key);
    }

    #[test]
    fn recovers_both_parities_when_x_exceeds_the_group_order() {
        // With z = 0 and s = r = 2, Q = r^-1(sR - zG) = R.
        // The two y coordinates are the roots of x^3 + 7 at x = n + 2.
        let mut signature = [0; SIGNATURE_BYTES];
        signature[31] = 2;
        signature[63] = 2;
        let even = hex(concat!(
            "04fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364143",
            "c94e559d14883e68cfda34341568bf1127153254788dd974c6af9bb9cd962a5c",
        ));
        let odd = hex(concat!(
            "04fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364143",
            "36b1aa62eb77c1973025cbcbea9740eed8eacdab8772268b395064453269d1d3",
        ));
        assert_eq!(recover(&[0; DIGEST_BYTES], &signature, 2), Ok(even));
        assert_eq!(recover(&[0; DIGEST_BYTES], &signature, 3), Ok(odd));
    }

    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    #[test]
    fn high_s_recovers_the_same_key_with_negated_point() {
        let (digest, mut signature, key) = fixture();
        // Subtract the fixture's low S from the secp256k1 group order.
        let mut borrow = false;
        for (value, limit) in signature[32..].iter_mut().zip(ORDER).rev() {
            let (difference, first_borrow) = limit.overflowing_sub(*value);
            let (difference, second_borrow) = difference.overflowing_sub(u8::from(borrow));
            *value = difference;
            borrow = first_borrow || second_borrow;
        }
        assert_eq!(recover(&digest, &signature, 0), Ok(key));
        assert_ne!(recover(&digest, &signature, 1).unwrap(), key);
    }

    #[test]
    fn rejects_out_of_range_scalars_and_recovery_ids() {
        let (digest, mut signature, _) = fixture();
        for id in [4, 27, 28, 255] {
            assert_eq!(
                recover(&digest, &signature, id),
                Err(Error::InvalidRecoveryId)
            );
        }
        let mut invalid_signature = signature;
        invalid_signature[32..].fill(0);
        assert_eq!(
            recover(&digest, &invalid_signature, 1),
            Err(Error::InvalidSignature)
        );
        signature[..32].copy_from_slice(&ORDER);
        assert_eq!(
            recover(&digest, &signature, 1),
            Err(Error::InvalidSignature)
        );
    }
}
