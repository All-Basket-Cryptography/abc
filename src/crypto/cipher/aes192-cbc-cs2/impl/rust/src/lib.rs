#![no_std]
#![forbid(unsafe_code)]
//! Fixed aes192-cbc-cs2 profile.

extern crate alloc;

pub use abc_aes_mode_extensions::Error;
use alloc::vec::Vec;

pub fn seal(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_mode_extensions::seal(14, key, iv, input)
}

pub fn open(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_aes_mode_extensions::open(14, key, iv, input)
}
