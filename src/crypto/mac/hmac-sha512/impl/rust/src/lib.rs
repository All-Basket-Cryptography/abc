#![no_std]
#![forbid(unsafe_code)]

//! Fixed hmac-sha512 profile.

pub use abc_extended_crypto::hmac_sha512::{authenticate, verify, TAG_BYTES};
