#![no_std]
#![forbid(unsafe_code)]

//! Fixed hmac-sha3-512 profile.

pub use abc_extended_crypto::hmac_sha3_512::{authenticate, verify, TAG_BYTES};
