#![no_std]
#![forbid(unsafe_code)]

//! kbkdf-kmac128 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(key: &[u8], label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::kmac(128, key, label, context, output)
}
