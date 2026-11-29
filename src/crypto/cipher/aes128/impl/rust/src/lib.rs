#![no_std]
#![forbid(unsafe_code)]

//! Fixed aes128 profile.

pub use abc_extended_crypto::aes128::{decrypt, encrypt, BLOCK_BYTES, KEY_BYTES};
