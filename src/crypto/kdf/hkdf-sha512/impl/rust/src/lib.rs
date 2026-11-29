#![no_std]
#![forbid(unsafe_code)]

//! Fixed hkdf-sha512 profile.

pub use abc_extended_crypto::hkdf_sha512::{derive, MAX_OUTPUT_BYTES};
pub use abc_extended_crypto::DeriveError;
