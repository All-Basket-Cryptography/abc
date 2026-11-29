#![no_std]
#![forbid(unsafe_code)]

//! Fixed xchacha20 profile.

pub use abc_xchacha::{xor, Error, KEY_BYTES, MAX_INPUT_BYTES, NONCE_BYTES};
