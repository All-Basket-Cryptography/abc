#![no_std]
#![forbid(unsafe_code)]

//! tuplehashxof128 public API.

pub use abc_sponge::Error;

/// Fills output for the ordered tuple and customization string.
pub fn digest(tuple: &[&[u8]], custom: &[u8], output: &mut [u8]) -> Result<(), Error> {
    abc_sponge::tuple_hash(128, true, tuple, custom, output)
}
