#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented aes192-kwp profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_aes_modes::Error;

pub fn seal(key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_modes::seal(17, key, context, input)
}

pub fn open(key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_modes::open(17, key, context, input)
}
