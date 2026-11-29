#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented aes128-kwp profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_aes_modes::Error;

pub fn seal(key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_modes::seal(16, key, context, input)
}

pub fn open(key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_modes::open(16, key, context, input)
}
