#![no_std]
#![forbid(unsafe_code)]
//! Fixed aes128-gmac profile.

pub use abc_aes_mode_extensions::Error;

pub fn authenticate(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<[u8; 16], Error> {
    abc_aes_mode_extensions::authenticate(19, key, nonce, aad)
}

pub fn verify(key: &[u8], nonce: &[u8], aad: &[u8], tag: &[u8]) -> bool {
    abc_aes_mode_extensions::verify(19, key, nonce, aad, tag)
}
