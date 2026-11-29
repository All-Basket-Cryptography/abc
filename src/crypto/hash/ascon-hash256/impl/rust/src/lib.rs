#![no_std]
#![forbid(unsafe_code)]

//! ascon-hash256 public API.

/// Returns the 32-byte digest of the message.
pub fn digest(message: &[u8]) -> [u8; 32] {
    abc_sponge::ascon_hash(message)
}
