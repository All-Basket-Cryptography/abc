use alloc::vec::Vec;
use hmac::{digest::KeyInit, Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroize;

use crate::{Error, MAX};

const MAX_DIGITS: usize = 8;

#[derive(Clone, Copy)]
struct Width {
    digits: usize,
    modulus: u32,
}

impl Width {
    fn new(key: &[u8], digits: usize) -> Result<Self, Error> {
        if !(16..=MAX).contains(&key.len()) {
            return Err(Error::InvalidInput);
        }
        let modulus = match digits {
            6 => 1_000_000,
            7 => 10_000_000,
            8 => 100_000_000,
            _ => return Err(Error::InvalidInput),
        };
        Ok(Self { digits, modulus })
    }

    // The supported hash outputs contain at least 20 bytes, so offsets 0..=15
    // always leave room for the four-byte dynamic truncation per RFC 4226.
    fn code(self, mut mac: impl Mac, counter: u64) -> [u8; MAX_DIGITS] {
        mac.update(&counter.to_be_bytes());
        let mut tag = mac.finalize().into_bytes();
        let offset = usize::from(tag[tag.len() - 1] & 0x0f);
        let truncated =
            u32::from_be_bytes(tag[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        tag[..].zeroize();

        let mut value = truncated % self.modulus;
        let mut code = [0; MAX_DIGITS];
        for digit in code[..self.digits].iter_mut().rev() {
            *digit = b'0' + (value % 10) as u8;
            value /= 10;
        }
        code
    }
}

fn keyed_mac<M: Mac + KeyInit>(key: &[u8]) -> M {
    <M as Mac>::new_from_slice(key).expect("HMAC admits arbitrary key lengths")
}

/// Keyed SHA-1 HMAC state for generating multiple codes in one verification window.
pub struct PreparedHotpSha1 {
    mac: Hmac<Sha1>,
    width: Width,
}

impl PreparedHotpSha1 {
    pub fn new(key: &[u8], digits: usize) -> Result<Self, Error> {
        let width = Width::new(key, digits)?;
        Ok(Self {
            mac: keyed_mac(key),
            width,
        })
    }

    /// Generate ASCII digits in the configured-width prefix of the returned buffer.
    pub fn code(&self, counter: u64) -> [u8; MAX_DIGITS] {
        self.width.code(self.mac.clone(), counter)
    }
}

pub(super) fn generate<M: Mac + KeyInit>(
    key: &[u8],
    counter: u64,
    digits: usize,
) -> Result<Vec<u8>, Error> {
    let width = Width::new(key, digits)?;
    let code = width.code(keyed_mac::<M>(key), counter);
    Ok(code[..digits].to_vec())
}
