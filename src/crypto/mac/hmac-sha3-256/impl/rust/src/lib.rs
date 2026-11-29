#![no_std]
#![forbid(unsafe_code)]

//! Fixed hmac-sha3-256 profile.

pub use abc_extended_crypto::hmac_sha3_256::{authenticate, verify, TAG_BYTES};
