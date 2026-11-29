#![no_std]
#![forbid(unsafe_code)]

//! kmacxof128 public API.

pub use abc_sponge::Error;

/// Fills output with a tag for the key, message and customization string.
pub fn authenticate(
    key: &[u8],
    message: &[u8],
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    abc_sponge::kmac(128, true, key, message, custom, output)
}
