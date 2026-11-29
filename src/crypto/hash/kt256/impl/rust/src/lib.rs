#![no_std]
#![forbid(unsafe_code)]

//! kt256 public API.

pub use abc_sponge::Error;

/// Fills positive-length output for the message and customization string.
pub fn digest(message: &[u8], custom: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_sponge::kt(256, message, custom, output)
}
