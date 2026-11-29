#![no_std]
#![forbid(unsafe_code)]

//! Public signature verification for the rsa2048-pss-sha384 profile.

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    abc_signature_verification::verify(5, public_key, message, signature)
}
