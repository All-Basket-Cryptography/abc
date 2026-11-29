#![no_std]
#![forbid(unsafe_code)]

//! Fixed aes128-gcm profile.

pub use abc_extended_crypto::aes128_gcm::{
    open_in_place, seal_in_place, Error, KEY_BYTES, MAX_AAD_BYTES, MAX_MESSAGE_BYTES, NONCE_BYTES,
    TAG_BYTES,
};
