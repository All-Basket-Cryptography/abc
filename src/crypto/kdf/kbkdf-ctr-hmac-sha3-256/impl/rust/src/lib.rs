#![no_std]
#![forbid(unsafe_code)]

//! kbkdf-ctr-hmac-sha3-256 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(key: &[u8], fixed_info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::counter_hmac(abc_key_derivation::Hash::Sha3256, key, fixed_info, output)
}
