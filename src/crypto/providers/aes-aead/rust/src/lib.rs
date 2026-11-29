#![no_std]
#![forbid(unsafe_code)]

//! Fixed-nonce-width AES AEAD profiles. Byte lengths and wire formats match
//! the shared ABC profiles.

extern crate alloc;

mod ccm;

use aes::cipher::KeyInit;
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{aead::AeadInOut, AesGcm};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const MAX_CCM_PAYLOAD: usize = (1 << 24) - 1;
pub const MAX_GCM_PAYLOAD: usize = i32::MAX as usize - TAG_BYTES;
pub const MAX_AAD: usize = i32::MAX as usize;

type Aes192Gcm = AesGcm<Aes192, aes_gcm::aead::consts::U12>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Aes192Gcm,
    Aes128Ccm,
    Aes192Ccm,
    Aes256Ccm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidKeyLength,
    InvalidNonceLength,
    AssociatedDataTooLong,
    PayloadTooLong,
    AllocationFailed,
    AuthenticationFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, fmt: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        fmt.write_str(match self {
            Self::InvalidKeyLength => "key length does not match the AES profile",
            Self::InvalidNonceLength => "nonce must be exactly 12 bytes",
            Self::AssociatedDataTooLong => "associated data exceeds the profile limit",
            Self::PayloadTooLong => "payload exceeds the profile limit",
            Self::AllocationFailed => "could not reserve the output buffer",
            Self::AuthenticationFailed => "authentication failed",
        })
    }
}

impl core::error::Error for Error {}

impl Profile {
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "aes192-gcm" => Some(Self::Aes192Gcm),
            "aes128-ccm" => Some(Self::Aes128Ccm),
            "aes192-ccm" => Some(Self::Aes192Ccm),
            "aes256-ccm" => Some(Self::Aes256Ccm),
            _ => None,
        }
    }

    pub const fn key_bytes(self) -> usize {
        match self {
            Self::Aes128Ccm => 16,
            Self::Aes192Ccm | Self::Aes192Gcm => 24,
            Self::Aes256Ccm => 32,
        }
    }

    pub const fn max_payload(self) -> usize {
        match self {
            Self::Aes192Gcm => MAX_GCM_PAYLOAD,
            _ => MAX_CCM_PAYLOAD,
        }
    }

    fn check_lengths(
        self,
        key: usize,
        nonce: usize,
        aad: usize,
        payload: usize,
    ) -> Result<(), Error> {
        if key != self.key_bytes() {
            return Err(Error::InvalidKeyLength);
        }
        if nonce != NONCE_BYTES {
            return Err(Error::InvalidNonceLength);
        }
        if aad > MAX_AAD {
            return Err(Error::AssociatedDataTooLong);
        }
        if payload > self.max_payload() {
            return Err(Error::PayloadTooLong);
        }
        Ok(())
    }

    /// Return ciphertext followed by its full 16-byte tag.
    ///
    /// Every encryption needs a unique nonce under its key.
    pub fn seal(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_lengths(key.len(), nonce.len(), aad.len(), plaintext.len())?;
        let nonce: &[u8; NONCE_BYTES] = nonce.try_into().map_err(|_| Error::InvalidNonceLength)?;
        let mut data = buffer(plaintext.len() + TAG_BYTES)?;
        data.extend_from_slice(plaintext);

        let tag = match self {
            Self::Aes192Gcm => cipher::<Aes192Gcm>(key)?
                .encrypt_inout_detached(nonce.into(), aad, data.as_mut_slice().into())
                .map(Into::into)
                .map_err(|_| Error::PayloadTooLong)?,
            Self::Aes128Ccm => ccm::seal(&cipher::<Aes128>(key)?, nonce, aad, &mut data),
            Self::Aes192Ccm => ccm::seal(&cipher::<Aes192>(key)?, nonce, aad, &mut data),
            Self::Aes256Ccm => ccm::seal(&cipher::<Aes256>(key)?, nonce, aad, &mut data),
        };
        data.extend_from_slice(&tag);
        Ok(core::mem::take(&mut *data))
    }

    /// Return owned plaintext only after verifying the complete tag.
    ///
    /// The packet and AAD are borrowed. Rejected packets never expose scratch
    /// plaintext, and the owned scratch buffer is cleared when it drops.
    pub fn open(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        packet: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let width = packet
            .len()
            .checked_sub(TAG_BYTES)
            .ok_or(Error::AuthenticationFailed)?;
        self.check_lengths(key.len(), nonce.len(), aad.len(), width)?;
        let nonce: &[u8; NONCE_BYTES] = nonce.try_into().map_err(|_| Error::InvalidNonceLength)?;
        let (ciphertext, tag) = packet.split_at(width);
        let tag: &[u8; TAG_BYTES] = tag.try_into().map_err(|_| Error::AuthenticationFailed)?;
        let mut data = buffer(ciphertext.len())?;
        data.extend_from_slice(ciphertext);

        match self {
            Self::Aes192Gcm => cipher::<Aes192Gcm>(key)?
                .decrypt_inout_detached(nonce.into(), aad, data.as_mut_slice().into(), tag.into())
                .map_err(|_| Error::AuthenticationFailed)?,
            Self::Aes128Ccm => ccm::open(&cipher::<Aes128>(key)?, nonce, aad, &mut data, tag)?,
            Self::Aes192Ccm => ccm::open(&cipher::<Aes192>(key)?, nonce, aad, &mut data, tag)?,
            Self::Aes256Ccm => ccm::open(&cipher::<Aes256>(key)?, nonce, aad, &mut data, tag)?,
        }
        Ok(core::mem::take(&mut *data))
    }
}

fn cipher<C: KeyInit>(key: &[u8]) -> Result<C, Error> {
    C::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)
}

fn buffer(capacity: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut data = Zeroizing::new(Vec::new());
    data.try_reserve_exact(capacity)
        .map_err(|_| Error::AllocationFailed)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_limits_guard_dispatch() {
        for profile in [
            Profile::Aes128Ccm,
            Profile::Aes192Ccm,
            Profile::Aes256Ccm,
            Profile::Aes192Gcm,
        ] {
            let key = profile.key_bytes();
            assert_eq!(
                profile.check_lengths(key, NONCE_BYTES, MAX_AAD, profile.max_payload()),
                Ok(())
            );
            assert_eq!(
                profile.check_lengths(key, NONCE_BYTES, MAX_AAD, profile.max_payload() + 1),
                Err(Error::PayloadTooLong)
            );
            assert_eq!(
                profile.check_lengths(key, NONCE_BYTES, MAX_AAD + 1, 0),
                Err(Error::AssociatedDataTooLong)
            );
            assert_eq!(
                profile.seal(&[0; 8], &[0; 12], &[], &[]),
                Err(Error::InvalidKeyLength)
            );
            assert_eq!(
                profile.seal(&[0; 32][..key], &[0; 11], &[], &[]),
                Err(Error::InvalidNonceLength)
            );
            assert_eq!(
                profile.open(&[0; 32][..key], &[0; 12], &[], &[0; 15]),
                Err(Error::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn ccm_aad_length_transition_matches_oracle() {
        // Independent OpenSSL AES-CCM outputs for the short and extended lengths.
        let vectors = [
            (
                65_279,
                [
                    0x6f, 0xc5, 0x5c, 0xb6, 0xe7, 0xa1, 0x2b, 0x20, 0x66, 0xc7, 0xe5, 0x2f, 0x07,
                    0x7a, 0x9b, 0x16, 0x68, 0x8f, 0xeb, 0xec, 0xfa,
                ],
            ),
            (
                65_280,
                [
                    0x6f, 0xc5, 0x5c, 0xb6, 0xe7, 0x60, 0x7f, 0x93, 0x34, 0xf6, 0x3d, 0xb4, 0xd1,
                    0x1f, 0x83, 0xe2, 0x29, 0xa8, 0xa3, 0x15, 0x94,
                ],
            ),
        ];
        let profile = Profile::Aes128Ccm;
        for (length, expected) in vectors {
            let aad: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
            let plain = [1, 2, 3, 4, 5];
            let packet = profile.seal(&[0; 16], &[0; 12], &aad, &plain).unwrap();
            assert_eq!(packet, expected);
            assert_eq!(
                profile.open(&[0; 16], &[0; 12], &aad, &packet).unwrap(),
                plain
            );
        }
    }

    #[test]
    fn damaged_ciphertext_and_tag_are_rejected() {
        for profile in [
            Profile::Aes128Ccm,
            Profile::Aes192Ccm,
            Profile::Aes256Ccm,
            Profile::Aes192Gcm,
        ] {
            let key = &[0; 32][..profile.key_bytes()];
            let nonce = &[1; NONCE_BYTES];
            let aad = b"authenticated context";
            let original = profile.seal(key, nonce, aad, b"abc").unwrap();
            assert_eq!(profile.open(key, nonce, aad, &original).unwrap(), b"abc");
            for i in 0..original.len() {
                let mut changed = original.clone();
                changed[i] ^= 0x80;
                assert_eq!(
                    profile.open(key, nonce, aad, &changed),
                    Err(Error::AuthenticationFailed)
                );
            }
            assert_eq!(
                profile.open(key, nonce, b"a different context", &original),
                Err(Error::AuthenticationFailed)
            );
        }
    }
}
