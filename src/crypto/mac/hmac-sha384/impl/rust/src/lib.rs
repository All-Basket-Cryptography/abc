#![no_std]
#![forbid(unsafe_code)]

//! Fixed hmac-sha384 profile.

pub use abc_extended_crypto::hmac_sha384::{authenticate, verify, TAG_BYTES};
