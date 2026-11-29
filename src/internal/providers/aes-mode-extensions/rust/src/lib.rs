#![no_std]
#![forbid(unsafe_code)]

//! Shared fixed-parameter AES feedback, ciphertext-stealing, and GMAC profiles.

extern crate alloc;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadCore, AeadInOut};
use aes_gcm::AesGcm;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;

type Block = [u8; 16];
type Aes192Gcm = AesGcm<Aes192, U12>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    AllocationFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "input does not match the fixed AES profile",
            Self::AllocationFailed => "could not allocate the output",
        })
    }
}

impl core::error::Error for Error {}

enum Aes {
    Bits128(Aes128),
    Bits192(Aes192),
    Bits256(Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Self, Error> {
        match key.len() {
            16 => Ok(Self::Bits128(
                Aes128::new_from_slice(key).map_err(|_| Error::InvalidInput)?,
            )),
            24 => Ok(Self::Bits192(
                Aes192::new_from_slice(key).map_err(|_| Error::InvalidInput)?,
            )),
            32 => Ok(Self::Bits256(
                Aes256::new_from_slice(key).map_err(|_| Error::InvalidInput)?,
            )),
            _ => Err(Error::InvalidInput),
        }
    }

    fn encrypt(&self, block: Block) -> Block {
        let mut buf = block.into();
        match self {
            Self::Bits128(cipher) => cipher.encrypt_block(&mut buf),
            Self::Bits192(cipher) => cipher.encrypt_block(&mut buf),
            Self::Bits256(cipher) => cipher.encrypt_block(&mut buf),
        }
        buf.into()
    }

    fn decrypt(&self, block: Block) -> Block {
        let mut buf = block.into();
        match self {
            Self::Bits128(cipher) => cipher.decrypt_block(&mut buf),
            Self::Bits192(cipher) => cipher.decrypt_block(&mut buf),
            Self::Bits256(cipher) => cipher.decrypt_block(&mut buf),
        }
        buf.into()
    }
}

fn xor(a: Block, b: Block) -> Block {
    core::array::from_fn(|index| a[index] ^ b[index])
}

fn key_size(profile: u8) -> usize {
    [16, 24, 32][usize::from((profile - 1) % 3)]
}

pub fn seal(profile: u8, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    transform(profile, key, iv, input, true)
}

pub fn open(profile: u8, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    transform(profile, key, iv, input, false)
}

fn transform(
    profile: u8,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>, Error> {
    if !(1..=18).contains(&profile)
        || key.len() != key_size(profile)
        || input.len() > i32::MAX as usize
    {
        return Err(Error::InvalidInput);
    }
    let iv: Block = iv.try_into().map_err(|_| Error::InvalidInput)?;
    let mode = (profile - 1) / 3;
    if (mode == 1 && input.len() % 16 != 0) || (mode >= 3 && input.len() < 16) {
        return Err(Error::InvalidInput);
    }
    let cipher = Aes::new(key)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len())
        .map_err(|_| Error::AllocationFailed)?;
    output.resize(input.len(), 0);
    match mode {
        0 => cfb(&cipher, iv, input, &mut output, 1, encrypt),
        1 => cfb(&cipher, iv, input, &mut output, 16, encrypt),
        2 => {
            let mut state = iv;
            for (piece, destination) in input.chunks(16).zip(output.chunks_mut(16)) {
                state = cipher.encrypt(state);
                write_xor(destination, piece, &state);
            }
        }
        _ => cts(&cipher, iv, input, &mut output, mode, encrypt),
    }
    Ok(output)
}

fn write_xor(output: &mut [u8], input: &[u8], mask: &[u8]) {
    for ((output, input), mask) in output.iter_mut().zip(input).zip(mask) {
        *output = input ^ mask;
    }
}

fn cfb(
    cipher: &Aes,
    mut state: Block,
    input: &[u8],
    output: &mut [u8],
    width: usize,
    encrypt: bool,
) {
    for (piece, destination) in input
        .chunks_exact(width)
        .zip(output.chunks_exact_mut(width))
    {
        write_xor(destination, piece, &cipher.encrypt(state));
        let ciphertext = if encrypt { &*destination } else { piece };
        state.copy_within(width.., 0);
        state[16 - width..].copy_from_slice(ciphertext);
    }
}

fn cbc(cipher: &Aes, mut previous: Block, input: &[u8], output: &mut [u8], encrypt: bool) -> Block {
    for (piece, destination) in input.chunks_exact(16).zip(output.chunks_exact_mut(16)) {
        let block: Block = piece.try_into().expect("full block");
        if encrypt {
            previous = cipher.encrypt(xor(previous, block));
            destination.copy_from_slice(&previous);
        } else {
            destination.copy_from_slice(&xor(previous, cipher.decrypt(block)));
            previous = block;
        }
    }
    previous
}

fn cts(cipher: &Aes, iv: Block, input: &[u8], output: &mut [u8], mode: u8, encrypt: bool) {
    if input.len() == 16 {
        cbc(cipher, iv, input, output, encrypt);
        return;
    }
    let prefix = ((input.len() - 1) / 16 - 1) * 16;
    let (prior, tail) = input.split_at(prefix);
    let (prior_out, tail_out) = output.split_at_mut(prefix);
    let previous = cbc(cipher, iv, prior, prior_out, encrypt);
    let width = tail.len() - 16;
    // CS1 keeps the short block first. CS2 does so only for an aligned input.
    let short_first = mode == 3 || (mode == 4 && width == 16);
    if encrypt {
        let (full, rest) = tail.split_at(16);
        let stolen = cipher.encrypt(xor(previous, full.try_into().expect("full block")));
        let mut padded = [0; 16];
        padded[..width].copy_from_slice(rest);
        let last = cipher.encrypt(xor(stolen, padded));
        let (short_out, last_out) = tail_blocks_mut(tail_out, width, short_first);
        short_out.copy_from_slice(&stolen[..width]);
        last_out.copy_from_slice(&last);
    } else {
        let (short, last) = if short_first {
            tail.split_at(width)
        } else {
            let (last, short) = tail.split_at(16);
            (short, last)
        };
        let unmasked = cipher.decrypt(last.try_into().expect("full block"));
        let mut stolen = unmasked;
        stolen[..width].copy_from_slice(short);
        let (full_out, rest_out) = tail_out.split_at_mut(16);
        full_out.copy_from_slice(&xor(previous, cipher.decrypt(stolen)));
        write_xor(rest_out, &unmasked, short);
    }
}

fn tail_blocks_mut(tail: &mut [u8], width: usize, short_first: bool) -> (&mut [u8], &mut [u8]) {
    if short_first {
        tail.split_at_mut(width)
    } else {
        let (last, short) = tail.split_at_mut(16);
        (short, last)
    }
}

fn gmac<C>(key: &[u8], nonce: &[u8; 12], aad: &[u8]) -> Result<[u8; 16], Error>
where
    C: KeyInit + AeadCore<NonceSize = U12, TagSize = U16> + AeadInOut,
{
    let cipher = C::new_from_slice(key).map_err(|_| Error::InvalidInput)?;
    cipher
        .encrypt_inout_detached(nonce.into(), aad, (&mut [][..]).into())
        .map(Into::into)
        .map_err(|_| Error::InvalidInput)
}

pub fn authenticate(profile: u8, key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<[u8; 16], Error> {
    if !(19..=21).contains(&profile)
        || key.len() != key_size(profile)
        || aad.len() > i32::MAX as usize
    {
        return Err(Error::InvalidInput);
    }
    let nonce = nonce.try_into().map_err(|_| Error::InvalidInput)?;
    match profile {
        19 => gmac::<aes_gcm::Aes128Gcm>(key, nonce, aad),
        20 => gmac::<Aes192Gcm>(key, nonce, aad),
        _ => gmac::<aes_gcm::Aes256Gcm>(key, nonce, aad),
    }
}

pub fn verify(profile: u8, key: &[u8], nonce: &[u8], aad: &[u8], tag: &[u8]) -> bool {
    tag.len() == 16
        && authenticate(profile, key, nonce, aad)
            .is_ok_and(|expected| bool::from(expected.as_slice().ct_eq(tag)))
}
