#![no_std]
#![forbid(unsafe_code)]

//! Fixed hkdf-sha384 profile.

pub use abc_extended_crypto::hkdf_sha384::{derive, MAX_OUTPUT_BYTES};
pub use abc_extended_crypto::DeriveError;
