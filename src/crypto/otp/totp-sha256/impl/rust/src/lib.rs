#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented totp-sha256 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn generate(key: &[u8], unix_seconds: u64, digits: usize) -> Result<Vec<u8>, Error> {
    abc_interop::run(15, key, &[], &[], unix_seconds, digits)
}
