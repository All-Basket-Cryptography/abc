#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented hmac-ripemd160 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn authenticate(key: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_interop::run(7, key, input, &[], 0, 0)
}
