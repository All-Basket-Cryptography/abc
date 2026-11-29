#![no_std]
#![forbid(unsafe_code)]

//! Fixed pbkdf2-hmac-sha384 profile.

pub use abc_extended_crypto::pbkdf2_hmac_sha384::{derive, MAX_ITERATIONS, MAX_OUTPUT_BYTES};
pub use abc_extended_crypto::DeriveError;
