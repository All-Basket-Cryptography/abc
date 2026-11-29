#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented hotp-sha1 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn generate(key: &[u8], counter: u64, digits: usize) -> Result<Vec<u8>, Error> {
    abc_interop::run(13, key, &[], &[], counter, digits)
}
