#![no_std]
#![forbid(unsafe_code)]

//! tls13-expand-label-sha256 derivation profile.

pub use abc_key_derivation::Error;

/// Fills output with the derived keying material.
pub fn derive(secret: &[u8], label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_key_derivation::tls13_expand_label(
        abc_key_derivation::Hash::Sha256,
        secret,
        label,
        context,
        output,
    )
}
