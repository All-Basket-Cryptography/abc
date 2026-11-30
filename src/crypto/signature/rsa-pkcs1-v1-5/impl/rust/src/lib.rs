#![no_std]
#![forbid(unsafe_code)]

//! Protocol-facing RSA PKCS #1 v1.5 verification with public keys.

pub use abc_signature_verification::RsaPkcs1Hash as Hash;

/// Verify with an exact 2048–4096-bit public modulus and exponent 65537.
///
/// Accepts canonical unsigned big-endian key integers and a signature as wide as the modulus.
/// The caller selects the digest from its own protocol policy.
pub fn verify(
    modulus: &[u8],
    exponent: &[u8],
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> bool {
    abc_signature_verification::verify_rsa_pkcs1(modulus, exponent, hash, message, signature)
}
