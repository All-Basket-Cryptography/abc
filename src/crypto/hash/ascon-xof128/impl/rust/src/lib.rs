#![no_std]
#![forbid(unsafe_code)]

//! ascon-xof128 public API.

pub use abc_sponge::Error;

/// Fills positive-length output for the message.
pub fn digest(message: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_sponge::ascon_xof(message, output)
}
