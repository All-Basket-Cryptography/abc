#![no_std]
#![forbid(unsafe_code)]

//! Raw RFC 8032 Ed25519 over the pinned native Dalek implementation.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;

#[cfg(feature = "os-rng")]
pub use abc_os_rng::EntropyUnavailable;

/// Generate a 32-byte raw seed from the system entropy source.
#[cfg(feature = "os-rng")]
pub fn generate_seed() -> Result<zeroize::Zeroizing<[u8; SEED_BYTES]>, EntropyUnavailable> {
    abc_os_rng::array()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationError {
    InvalidPublicKey,
    InvalidSignature,
}

impl core::fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPublicKey => "Ed25519 public key decoding failed",
            Self::InvalidSignature => "Ed25519 strict verification failed",
        })
    }
}

impl core::error::Error for VerificationError {}

/// Derive the raw public key from a 32-byte Ed25519 seed.
pub fn public_key(seed: &[u8; SEED_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Sign the exact message bytes in pure Ed25519 mode with the supplied seed.
pub fn sign(seed: &[u8; SEED_BYTES], message: &[u8]) -> [u8; SIGNATURE_BYTES] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Admit a canonical, non-small-order Ed25519 public key.
pub fn validate_public_key(public_key: &[u8; PUBLIC_KEY_BYTES]) -> Result<(), VerificationError> {
    if decode_public_key(public_key)?.is_weak() {
        return Err(VerificationError::InvalidPublicKey);
    }
    Ok(())
}

/// Verify canonical RFC 8032 encodings with Dalek's strict point policy.
pub fn verify_strict(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<(), VerificationError> {
    let key = decode_public_key(public_key)?;
    if !canonical_encoding(signature.first_chunk().expect("signature contains a point")) {
        return Err(VerificationError::InvalidSignature);
    }
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| VerificationError::InvalidSignature)
}

fn decode_public_key(
    public_key: &[u8; PUBLIC_KEY_BYTES],
) -> Result<VerifyingKey, VerificationError> {
    if !canonical_encoding(public_key) {
        return Err(VerificationError::InvalidPublicKey);
    }
    VerifyingKey::from_bytes(public_key).map_err(|_| VerificationError::InvalidPublicKey)
}

fn canonical_encoding(point: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    // Compare the encoded y coordinate with 2^255 - 19 after masking x's sign.
    point[31] & 0x7f != 0x7f || point[1..31].iter().any(|&byte| byte != 0xff) || point[0] < 0xed
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn rejects_out_of_range_y_on_public_and_nonce_points() {
        let seed = [7; SEED_BYTES];
        let valid_key = public_key(&seed);
        let message = b"ABC canonical Ed25519 test";
        let valid_signature = sign(&seed, message);
        for sign_bit in [0, 0x80] {
            for low_byte in [0xed, 0xee, 0xff] {
                let mut noncanonical = [0xff; PUBLIC_KEY_BYTES];
                noncanonical[31] = 0x7f | sign_bit;
                noncanonical[0] = low_byte;
                assert_eq!(
                    validate_public_key(&noncanonical),
                    Err(VerificationError::InvalidPublicKey)
                );
                assert_eq!(
                    verify_strict(&noncanonical, message, &valid_signature),
                    Err(VerificationError::InvalidPublicKey)
                );
                let mut signature = valid_signature;
                signature[..PUBLIC_KEY_BYTES].copy_from_slice(&noncanonical);
                assert_eq!(
                    verify_strict(&valid_key, message, &signature),
                    Err(VerificationError::InvalidSignature)
                );
            }
        }
        assert_eq!(verify_strict(&valid_key, message, &valid_signature), Ok(()));
        assert_eq!(validate_public_key(&valid_key), Ok(()));
    }

    #[test]
    fn public_key_validation_rejects_identity() {
        let mut identity = [0; PUBLIC_KEY_BYTES];
        identity[0] = 1;
        assert_eq!(
            validate_public_key(&identity),
            Err(VerificationError::InvalidPublicKey)
        );
    }
}

#[cfg(all(test, feature = "os-rng"))]
mod seed_tests {
    use super::*;

    #[test]
    fn generated_seed_signs_and_verifies_with_the_raw_sdk() {
        let seed = generate_seed().unwrap();
        let public = public_key(&seed);
        let message = b"ABC generated Ed25519 seed";
        let signature = sign(&seed, message);
        assert_eq!(verify_strict(&public, message, &signature), Ok(()));
        assert!(verify_strict(&public, b"another message", &signature).is_err());
    }
}
