#![no_std]
#![forbid(unsafe_code)]

//! kmac256 public API.

pub use abc_sponge::Error;

/// Fills output with a tag for the key, message and customization string.
pub fn authenticate(
    key: &[u8],
    message: &[u8],
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    abc_sponge::kmac(256, false, key, message, custom, output)
}
