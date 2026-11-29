#![no_std]
#![forbid(unsafe_code)]

//! Fixed pbkdf2-hmac-sha512 profile.

pub use abc_extended_crypto::pbkdf2_hmac_sha512::{derive, MAX_ITERATIONS, MAX_OUTPUT_BYTES};
pub use abc_extended_crypto::DeriveError;
