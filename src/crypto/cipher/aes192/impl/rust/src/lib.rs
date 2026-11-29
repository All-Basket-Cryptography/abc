#![no_std]
#![forbid(unsafe_code)]

//! Fixed aes192 profile.

pub use abc_extended_crypto::aes192::{decrypt, encrypt, BLOCK_BYTES, KEY_BYTES};
