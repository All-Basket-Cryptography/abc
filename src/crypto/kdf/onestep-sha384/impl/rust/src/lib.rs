#![no_std]
#![forbid(unsafe_code)]

//! onestep-sha384 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(secret: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::one_step(abc_key_derivation::Hash::Sha384, secret, info, output)
}
