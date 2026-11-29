#![no_std]
#![forbid(unsafe_code)]

//! x963kdf-sha3-256 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(secret: &[u8], shared_info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::x963(
        abc_key_derivation::Hash::Sha3256,
        secret,
        shared_info,
        output,
    )
}
