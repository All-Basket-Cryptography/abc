#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented compatibility profiles. Provider digests remain in RustCrypto.

extern crate alloc;

use alloc::{vec, vec::Vec};
use hmac::{digest::core_api::BlockSizeUser, Mac, SimpleHmac};
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha512, Sha512_224, Sha512_256};
use sha3::{Keccak256, Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use sm3::Sm3;
use zeroize::Zeroizing;

const MAX: usize = i32::MAX as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    OutputTooLarge,
}

fn hmac<D: Digest + BlockSizeUser>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <SimpleHmac<D> as Mac>::new_from_slice(key).expect("HMAC admits arbitrary key lengths");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

fn output(size: usize) -> Result<Vec<u8>, Error> {
    let mut result = Vec::new();
    result.try_reserve_exact(size).map_err(|_| Error::OutputTooLarge)?;
    result.resize(size, 0);
    Ok(result)
}

fn otp(id: u8, key: &[u8], factor: u64, digits: usize) -> Result<Vec<u8>, Error> {
    if key.len() < 16 || !(6..=8).contains(&digits) {
        return Err(Error::InvalidInput);
    }
    let counter = if id == 13 { factor } else { factor / 30 };
    let encoded = counter.to_be_bytes();
    let tag = Zeroizing::new(match id {
        13 | 14 => hmac::<Sha1>(key, &[&encoded]),
        15 => hmac::<Sha256>(key, &[&encoded]),
        16 => hmac::<Sha512>(key, &[&encoded]),
        _ => return Err(Error::InvalidInput),
    });
    let offset = usize::from(tag[tag.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes(tag[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    let mut value = binary % 10u32.pow(digits as u32);
    let mut code = vec![b'0'; digits];
    for digit in code.iter_mut().rev() {
        *digit += (value % 10) as u8;
        value /= 10;
    }
    Ok(code)
}

fn hkdf<D: Digest + BlockSizeUser>(
    ikm: &[u8], salt: &[u8], info: &[u8], size: usize,
) -> Result<Vec<u8>, Error> {
    let width = <D as Digest>::output_size();
    if size > 255 * width {
        return Err(Error::InvalidInput);
    }
    let prk = Zeroizing::new(hmac::<D>(salt, &[ikm]));
    let mut result = output(size)?;
    let mut preceding = Zeroizing::new(Vec::new());
    for (index, chunk) in result.chunks_mut(width).enumerate() {
        let counter = [(index + 1) as u8];
        preceding = Zeroizing::new(hmac::<D>(&prk, &[&preceding, info, &counter]));
        chunk.copy_from_slice(&preceding[..chunk.len()]);
    }
    Ok(result)
}

/// Dispatches a fixed profile from an algorithm-owned public facade.
pub fn run(
    id: u8, key: &[u8], input: &[u8], context: &[u8], factor: u64, size: usize,
) -> Result<Vec<u8>, Error> {
    if [key.len(), input.len(), context.len(), size].into_iter().any(|length| length > MAX) {
        return Err(Error::InvalidInput);
    }
    match id {
        1 => Ok(Sha1::digest(input).to_vec()),
        2 => Ok(Sm3::digest(input).to_vec()),
        3 => Ok(Ripemd160::digest(input).to_vec()),
        4 => Ok(Keccak256::digest(input).to_vec()),
        5 => Ok(hmac::<Sha1>(key, &[input])),
        6 => Ok(hmac::<Sm3>(key, &[input])),
        7 => Ok(hmac::<Ripemd160>(key, &[input])),
        8 => Ok(hmac::<Sha224>(key, &[input])),
        9 => Ok(hmac::<Sha512_224>(key, &[input])),
        10 => Ok(hmac::<Sha512_256>(key, &[input])),
        11 => Ok(hmac::<Sha3_224>(key, &[input])),
        12 => Ok(hmac::<Sha3_384>(key, &[input])),
        13..=16 => otp(id, key, factor, size),
        17 => {
            if !(1..=i32::MAX as u64).contains(&factor) || size == 0 {
                return Err(Error::InvalidInput);
            }
            let mut result = output(size)?;
            pbkdf2::pbkdf2_hmac::<Sha1>(key, input, factor as u32, &mut result);
            Ok(result)
        }
        18 => hkdf::<Sha3_256>(key, input, context, size),
        19 => hkdf::<Sha3_512>(key, input, context, size),
        20 => hkdf::<Sm3>(key, input, context, size),
        _ => Err(Error::InvalidInput),
    }
}
