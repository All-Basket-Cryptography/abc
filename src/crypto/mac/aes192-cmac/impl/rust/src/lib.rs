#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented aes192-cmac profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_aes_modes::Error;

pub fn authenticate(key: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_modes::seal(8, key, &[], input)
}
