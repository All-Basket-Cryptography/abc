#![no_std]
#![forbid(unsafe_code)]

//! Verify who signed an Ethereum `personal_sign` message.
//!
//! The signed digest is EIP-191 version `0x45`:
//! `keccak256("\x19Ethereum Signed Message:\n" || decimal length || message)`.
//! The signature is `r || s || v`. This crate accepts `v` as 0, 1, 27 or 28 and
//! requires `s` in the lower half of the group order, so one signer has one
//! accepted encoding for a given nonce. Recovery comes from
//! `abc-secp256k1-recovery`.

use sha3::{Digest, Keccak256};

pub const ADDRESS_BYTES: usize = 20;
/// `0x` followed by 40 hexadecimal digits.
pub const CHECKSUM_ADDRESS_BYTES: usize = 42;
pub const SIGNATURE_BYTES: usize = 65;
pub const DIGEST_BYTES: usize = 32;

/// `floor(n / 2)` for the secp256k1 group order `n`, big-endian.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRecoveryId,
    InvalidSignature,
    SignerMismatch,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidRecoveryId => "recovery byte must be 0, 1, 27 or 28",
            Self::InvalidSignature => "invalid secp256k1 signature",
            Self::SignerMismatch => "the message was signed by another address",
        })
    }
}

impl core::error::Error for Error {}

/// The EIP-191 personal message digest of the exact message bytes.
pub fn message_digest(message: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    let mut length = message.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (length % 10) as u8;
        length /= 10;
        if length == 0 {
            break;
        }
    }
    let mut hash = Keccak256::new();
    hash.update(b"\x19Ethereum Signed Message:\n");
    hash.update(&digits[start..]);
    hash.update(message);
    hash.finalize().into()
}

/// The address of an uncompressed SEC 1 point (`0x04 || x || y`).
fn address_of(public_key: &[u8; abc_secp256k1_recovery::PUBLIC_KEY_BYTES]) -> [u8; ADDRESS_BYTES] {
    let hash = Keccak256::digest(&public_key[1..]);
    let mut address = [0; ADDRESS_BYTES];
    address.copy_from_slice(&hash[12..]);
    address
}

/// Recover the address that signed `message`.
pub fn recover_address(
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<[u8; ADDRESS_BYTES], Error> {
    let recovery_id = match signature[64] {
        v @ (0 | 1) => v,
        v @ (27 | 28) => v - 27,
        _ => return Err(Error::InvalidRecoveryId),
    };
    let scalars: &[u8; 64] = signature.first_chunk().expect("65 bytes hold r and s");
    if scalars[32..] > HALF_ORDER[..] {
        return Err(Error::InvalidSignature);
    }
    let public_key =
        abc_secp256k1_recovery::recover(&message_digest(message), scalars, recovery_id)
            .map_err(|_| Error::InvalidSignature)?;
    Ok(address_of(&public_key))
}

/// Check that `address` signed `message`.
pub fn verify(
    address: &[u8; ADDRESS_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<(), Error> {
    if recover_address(message, signature)? == *address {
        Ok(())
    } else {
        Err(Error::SignerMismatch)
    }
}

/// The EIP-55 mixed-case spelling of an address, as ASCII bytes.
pub fn checksum_address(address: &[u8; ADDRESS_BYTES]) -> [u8; CHECKSUM_ADDRESS_BYTES] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = [0; CHECKSUM_ADDRESS_BYTES];
    output[..2].copy_from_slice(b"0x");
    for (pair, byte) in output[2..].as_chunks_mut::<2>().0.iter_mut().zip(address) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
    let hash = Keccak256::digest(&output[2..]);
    for (index, character) in output[2..].iter_mut().enumerate() {
        let nibble = if index % 2 == 0 {
            hash[index / 2] >> 4
        } else {
            hash[index / 2] & 0x0f
        };
        if nibble >= 8 {
            character.make_ascii_uppercase();
        }
    }
    output
}
