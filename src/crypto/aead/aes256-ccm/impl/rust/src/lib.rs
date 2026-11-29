#![no_std]
#![forbid(unsafe_code)]

//! Fixed aes256-ccm profile.

extern crate alloc;

use abc_aes_aead::Profile;
use alloc::vec::Vec;

pub use abc_aes_aead::{Error, MAX_AAD, NONCE_BYTES, TAG_BYTES};

const PROFILE: Profile = Profile::Aes256Ccm;
pub const KEY_BYTES: usize = PROFILE.key_bytes();
pub const MAX_PAYLOAD: usize = PROFILE.max_payload();

/// Return ciphertext followed by the full tag. Use a unique nonce for this key.
pub fn seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    PROFILE.seal(key, nonce, aad, plaintext)
}

/// Return plaintext after authenticating the combined packet.
pub fn open(key: &[u8], nonce: &[u8], aad: &[u8], packet: &[u8]) -> Result<Vec<u8>, Error> {
    PROFILE.open(key, nonce, aad, packet)
}
