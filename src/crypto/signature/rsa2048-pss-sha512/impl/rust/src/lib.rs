#![no_std]
#![forbid(unsafe_code)]

//! Public signature verification for the rsa2048-pss-sha512 profile.

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    abc_signature_verification::verify(6, public_key, message, signature)
}
