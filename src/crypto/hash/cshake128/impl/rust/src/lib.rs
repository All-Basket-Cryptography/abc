#![no_std]
#![forbid(unsafe_code)]

//! cshake128 public API.

pub use abc_sponge::Error;

/// Fills output using the message, function name and customization string.
pub fn digest(message: &[u8], name: &[u8], custom: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_sponge::cshake(128, message, name, custom, output)
}
