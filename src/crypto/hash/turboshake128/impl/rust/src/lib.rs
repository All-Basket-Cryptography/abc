#![no_std]
#![forbid(unsafe_code)]

//! turboshake128 public API.

pub use abc_sponge::Error;

/// Fills positive-length output using a domain byte in 1 through 127.
pub fn digest(message: &[u8], domain: u8, output: &mut [u8]) -> Result<(), Error> {
    abc_sponge::turbo_shake(128, message, domain, output)
}
