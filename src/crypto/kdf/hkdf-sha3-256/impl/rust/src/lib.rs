#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented hkdf-sha3-256 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn derive(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, Error> {
    abc_interop::run(18, ikm, salt, info, 0, length)
}
