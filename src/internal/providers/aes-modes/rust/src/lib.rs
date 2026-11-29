#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use alloc::{vec, vec::Vec};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type Block = [u8; 16];
const WRAP_IV: [u8; 8] = [0xa6; 8];
const PADDED_IV: [u8; 4] = [0xa6, 0x59, 0x59, 0xa6];
const MAX_INPUT: usize = i32::MAX as usize - 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    AuthenticationFailed,
}

enum Aes {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Self, Error> {
        match key.len() {
            16 => Ok(Self::A128(Aes128::new_from_slice(key).map_err(|_| Error::InvalidInput)?)),
            24 => Ok(Self::A192(Aes192::new_from_slice(key).map_err(|_| Error::InvalidInput)?)),
            32 => Ok(Self::A256(Aes256::new_from_slice(key).map_err(|_| Error::InvalidInput)?)),
            _ => Err(Error::InvalidInput),
        }
    }

    fn enc(&self, block: Block) -> Block {
        let mut value = block.into();
        match self {
            Self::A128(cipher) => cipher.encrypt_block(&mut value),
            Self::A192(cipher) => cipher.encrypt_block(&mut value),
            Self::A256(cipher) => cipher.encrypt_block(&mut value),
        }
        value.into()
    }

    fn dec(&self, block: Block) -> Block {
        let mut value = block.into();
        match self {
            Self::A128(cipher) => cipher.decrypt_block(&mut value),
            Self::A192(cipher) => cipher.decrypt_block(&mut value),
            Self::A256(cipher) => cipher.decrypt_block(&mut value),
        }
        value.into()
    }
}

fn xor(left: Block, right: Block) -> Block {
    core::array::from_fn(|index| left[index] ^ right[index])
}

fn double(input: Block) -> Block {
    let mut result = core::array::from_fn(|index| {
        (input[index] << 1) | (input.get(index + 1).copied().unwrap_or(0) >> 7)
    });
    result[15] ^= 0x87 & 0u8.wrapping_sub(input[0] >> 7);
    result
}

fn cmac(cipher: &Aes, input: &[u8]) -> Block {
    let k1 = double(cipher.enc([0; 16]));
    let prior = input.len().saturating_sub(1) / 16 * 16;
    let mut state = [0; 16];
    for block in input[..prior].chunks_exact(16) {
        state = cipher.enc(xor(state, block.try_into().unwrap()));
    }
    let tail = &input[prior..];
    let mut last = [0; 16];
    last[..tail.len()].copy_from_slice(tail);
    let subkey = if tail.len() == 16 {
        k1
    } else {
        last[tail.len()] = 0x80;
        double(k1)
    };
    cipher.enc(xor(state, xor(last, subkey)))
}

fn ctr(cipher: &Aes, start: Block, input: &[u8]) -> Result<Vec<u8>, Error> {
    let counter = u128::from_be_bytes(start);
    let last_offset = input.len().div_ceil(16).saturating_sub(1) as u128;
    if counter.checked_add(last_offset).is_none() {
        return Err(Error::InvalidInput);
    }
    let mut output = Vec::with_capacity(input.len());
    for (offset, chunk) in input.chunks(16).enumerate() {
        let mask = cipher.enc((counter + offset as u128).to_be_bytes());
        output.extend(chunk.iter().zip(mask).map(|(&value, mask)| value ^ mask));
    }
    Ok(output)
}

fn cbc(cipher: &Aes, mut previous: Block, input: &[u8], opening: bool) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    for block in input.chunks_exact(16) {
        let block: Block = block.try_into().unwrap();
        let next = if opening {
            let plaintext = xor(cipher.dec(block), previous);
            previous = block;
            plaintext
        } else {
            previous = cipher.enc(xor(block, previous));
            previous
        };
        output.extend_from_slice(&next);
    }
    output
}

fn synthetic_iv(cipher: &Aes, context: &[u8], input: &[u8]) -> Block {
    let prefix = xor(double(cmac(cipher, &[0; 16])), cmac(cipher, context));
    if input.len() >= 16 {
        let mut final_component = Zeroizing::new(input.to_vec());
        let last = final_component.len() - 16;
        for (byte, mask) in final_component[last..].iter_mut().zip(prefix) {
            *byte ^= mask;
        }
        cmac(cipher, &final_component)
    } else {
        let mut padded = [0; 16];
        padded[..input.len()].copy_from_slice(input);
        padded[input.len()] = 0x80;
        cmac(cipher, &xor(padded, double(prefix)))
    }
}

fn siv_counter(mut iv: Block) -> Block {
    iv[8] &= 0x7f;
    iv[12] &= 0x7f;
    iv
}

fn siv(mac: &Aes, cipher: &Aes, context: &[u8], input: &[u8], opening: bool) -> Result<Vec<u8>, Error> {
    if opening {
        let (tag, ciphertext) = input.split_at(16);
        let tag: Block = tag.try_into().unwrap();
        let mut plaintext = ctr(cipher, siv_counter(tag), ciphertext)?;
        if bool::from(tag.ct_eq(&synthetic_iv(mac, context, &plaintext))) {
            Ok(plaintext)
        } else {
            plaintext.zeroize();
            Err(Error::AuthenticationFailed)
        }
    } else {
        let iv = synthetic_iv(mac, context, input);
        let mut output = iv.to_vec();
        output.extend_from_slice(&ctr(cipher, siv_counter(iv), input)?);
        Ok(output)
    }
}

fn kw_rounds(cipher: &Aes, initial: [u8; 8], input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len() + 8);
    output.extend_from_slice(&initial);
    output.extend_from_slice(input);
    let (integrity, body) = output.split_at_mut(8);
    let count = body.len() / 8;
    let mut block = [0; 16];
    for round in 0..6 {
        for (index, part) in body.chunks_exact_mut(8).enumerate() {
            block[..8].copy_from_slice(integrity);
            block[8..].copy_from_slice(part);
            block = cipher.enc(block);
            let t = ((round * count + index + 1) as u64).to_be_bytes();
            for offset in 0..8 {
                integrity[offset] = block[offset] ^ t[offset];
            }
            part.copy_from_slice(&block[8..]);
        }
    }
    output
}

fn kw_reverse(cipher: &Aes, input: &[u8]) -> ([u8; 8], Vec<u8>) {
    let mut integrity: [u8; 8] = input[..8].try_into().unwrap();
    let mut output = input[8..].to_vec();
    let count = output.len() / 8;
    let mut block = [0; 16];
    for round in (0..6).rev() {
        for (index, part) in output.chunks_exact_mut(8).enumerate().rev() {
            let t = ((round * count + index + 1) as u64).to_be_bytes();
            for offset in 0..8 {
                block[offset] = integrity[offset] ^ t[offset];
            }
            block[8..].copy_from_slice(part);
            block = cipher.dec(block);
            integrity.copy_from_slice(&block[..8]);
            part.copy_from_slice(&block[8..]);
        }
    }
    (integrity, output)
}

fn wrap(cipher: &Aes, input: &[u8], padded: bool, opening: bool) -> Result<Vec<u8>, Error> {
    if !opening {
        if !padded {
            return Ok(kw_rounds(cipher, WRAP_IV, input));
        }
        let mut iv = [0; 8];
        iv[..4].copy_from_slice(&PADDED_IV);
        iv[4..].copy_from_slice(&(input.len() as u32).to_be_bytes());
        let size = input.len().next_multiple_of(8);
        let mut plaintext = Zeroizing::new(vec![0; size]);
        plaintext[..input.len()].copy_from_slice(input);
        if size == 8 {
            let mut block = [0; 16];
            block[..8].copy_from_slice(&iv);
            block[8..].copy_from_slice(&plaintext);
            return Ok(cipher.enc(block).to_vec());
        }
        return Ok(kw_rounds(cipher, iv, &plaintext));
    }
    let (integrity, mut output) = if padded && input.len() == 16 {
        let block = cipher.dec(input.try_into().unwrap());
        (block[..8].try_into().unwrap(), block[8..].to_vec())
    } else {
        kw_reverse(cipher, input)
    };
    let length = if padded {
        let length = u32::from_be_bytes(integrity[4..].try_into().unwrap()) as usize;
        let mut padding = 0;
        for (index, &byte) in output.iter().enumerate().skip(output.len() - 7) {
            padding |= byte & 0u8.wrapping_sub(u8::from(index >= length));
        }
        let valid = integrity[..4].ct_eq(&PADDED_IV)
            & padding.ct_eq(&0)
            & subtle::Choice::from(u8::from((length <= output.len()) & (length > output.len() - 8)));
        bool::from(valid).then_some(length)
    } else if bool::from(integrity.ct_eq(&WRAP_IV)) {
        Some(output.len())
    } else {
        None
    };
    match length {
        Some(length) => {
            output.truncate(length);
            Ok(output)
        }
        None => {
            output.zeroize();
            Err(Error::AuthenticationFailed)
        }
    }
}

fn advance_tweak(mut tweak: Block) -> Block {
    let mut carry = 0;
    for byte in &mut tweak {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    tweak[0] ^= 0x87 & 0u8.wrapping_sub(carry);
    tweak
}

fn xts_block(cipher: &Aes, block: Block, tweak: Block, opening: bool) -> Block {
    let masked = xor(block, tweak);
    xor(if opening { cipher.dec(masked) } else { cipher.enc(masked) }, tweak)
}

fn xts(cipher: &Aes, tw: &Aes, context: Block, input: &[u8], opening: bool) -> Vec<u8> {
    let mut tweak = tw.enc(context);
    let remaining = input.len() % 16;
    let prefix = if remaining == 0 { input.len() } else { input.len() - remaining - 16 };
    let mut output = Vec::with_capacity(input.len());
    for block in input[..prefix].chunks_exact(16) {
        output.extend_from_slice(&xts_block(cipher, block.try_into().unwrap(), tweak, opening));
        tweak = advance_tweak(tweak);
    }
    if remaining != 0 {
        let full: Block = input[prefix..prefix + 16].try_into().unwrap();
        let next = advance_tweak(tweak);
        let (first, last) = if opening { (next, tweak) } else { (tweak, next) };
        let intermediate = xts_block(cipher, full, first, opening);
        let mut stolen = intermediate;
        stolen[..remaining].copy_from_slice(&input[prefix + 16..]);
        output.extend_from_slice(&xts_block(cipher, stolen, last, opening));
        output.extend_from_slice(&intermediate[..remaining]);
    }
    output
}

fn transform(id: u8, key: &[u8], context: &[u8], input: &[u8], opening: bool) -> Result<Vec<u8>, Error> {
    let (size, split) = match id {
        1..=9 | 13..=18 => (16 + (usize::from(id) - 1) % 3 * 8, false),
        10..=12 => (16 + (usize::from(id) - 10) * 8, true),
        19 => (16, true),
        20 => (32, true),
        _ => return Err(Error::InvalidInput),
    };
    let overhead = if opening {
        match id { 10..=12 => 16, 13..=15 => 8, 16..=18 => 15, _ => 0 }
    } else { 0 };
    if key.len() != size * if split { 2 } else { 1 }
        || input.len() > MAX_INPUT + overhead
        || context.len() > MAX_INPUT
    {
        return Err(Error::InvalidInput);
    }
    let n = input.len();
    let valid = match id {
        1..=3 => context.len() == 16 && n != 0 && n.is_multiple_of(16),
        4..=6 => context.len() == 16,
        7..=9 => context.is_empty() && !opening,
        10..=12 => !opening || n >= 16,
        13..=15 => context.is_empty() && n >= if opening { 24 } else { 16 } && n.is_multiple_of(8),
        16..=18 => context.is_empty() && if opening { n >= 16 && n.is_multiple_of(8) } else { n != 0 },
        19..=20 => context.len() == 16 && (16..=1 << 24).contains(&n)
            && !bool::from(key[..size].ct_eq(&key[size..])),
        _ => unreachable!(),
    };
    if !valid {
        return Err(Error::InvalidInput);
    }
    let cipher = Aes::new(&key[..size])?;
    match id {
        1..=3 => Ok(cbc(&cipher, context.try_into().unwrap(), input, opening)),
        4..=6 => ctr(&cipher, context.try_into().unwrap(), input),
        7..=9 => Ok(cmac(&cipher, input).to_vec()),
        10..=12 => siv(&cipher, &Aes::new(&key[size..])?, context, input, opening),
        13..=18 => wrap(&cipher, input, id >= 16, opening),
        19..=20 => Ok(xts(&cipher, &Aes::new(&key[size..])?, context.try_into().unwrap(), input, opening)),
        _ => unreachable!(),
    }
}

pub fn seal(id: u8, key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    transform(id, key, context, input, false)
}

pub fn open(id: u8, key: &[u8], context: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    transform(id, key, context, input, true)
}
