#![no_std]
#![forbid(unsafe_code)]

//! Fixed xchacha20-poly1305 profile.

pub use abc_xchacha::{
    open, seal, seal_in_place, Error, KEY_BYTES, MAX_INPUT_BYTES, MAX_PLAINTEXT_BYTES, NONCE_BYTES,
    TAG_BYTES,
};
