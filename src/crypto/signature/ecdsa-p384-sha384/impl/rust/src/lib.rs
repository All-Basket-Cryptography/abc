#![no_std]
#![forbid(unsafe_code)]

//! Public signature verification for the ecdsa-p384-sha384 profile.

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    abc_signature_verification::verify(16, public_key, message, signature)
}

/// Verify a canonical ASN.1 DER signature with an uncompressed SEC 1 public key.
pub fn verify_der(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(raw) = abc_signature_verification::p384_signature_from_der(signature) else {
        return false;
    };
    verify(public_key, message, &raw)
}
