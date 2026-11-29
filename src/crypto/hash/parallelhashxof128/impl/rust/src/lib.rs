#![no_std]
#![forbid(unsafe_code)]

//! parallelhashxof128 public API.

pub use abc_sponge::Error;

/// Fills output using the message, positive block size and customization string.
pub fn digest(
    message: &[u8],
    block_size: usize,
    custom: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    abc_sponge::parallel_hash(128, true, message, block_size, custom, output)
}
