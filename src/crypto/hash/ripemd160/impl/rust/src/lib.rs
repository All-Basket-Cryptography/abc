#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented ripemd160 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn digest(input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_interop::run(3, &[], input, &[], 0, 0)
}
