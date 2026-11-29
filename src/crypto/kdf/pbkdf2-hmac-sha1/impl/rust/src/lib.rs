#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented pbkdf2-hmac-sha1 profile.

extern crate alloc;

use alloc::vec::Vec;
pub use abc_interop::Error;

pub fn derive(password: &[u8], salt: &[u8], iterations: u32, length: usize) -> Result<Vec<u8>, Error> {
    abc_interop::run(17, password, salt, &[], u64::from(iterations), length)
}
