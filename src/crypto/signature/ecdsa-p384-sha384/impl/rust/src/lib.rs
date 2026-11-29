#![no_std]
#![forbid(unsafe_code)]

//! Public signature verification for the ecdsa-p384-sha384 profile.

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    abc_signature_verification::verify(16, public_key, message, signature)
}
