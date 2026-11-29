#![no_std]
#![forbid(unsafe_code)]

//! onestep-hmac-sha3-256 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(secret: &[u8], info: &[u8], salt: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::one_step_hmac(
        abc_key_derivation::Hash::Sha3256,
        secret,
        info,
        salt,
        output,
    )
}
