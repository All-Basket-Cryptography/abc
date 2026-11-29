//! The SP 800-38C CCM mode for exactly 12-byte nonces and 16-byte tags.

use aes::cipher::{consts::U16, BlockCipherEncrypt};
use subtle::ConstantTimeEq;

use crate::{Error, NONCE_BYTES, TAG_BYTES};

type Block = [u8; 16];

fn encrypt<C: BlockCipherEncrypt<BlockSize = U16>>(cipher: &C, input: Block) -> Block {
    let mut block = input.into();
    cipher.encrypt_block(&mut block);
    block.into()
}

fn counter(nonce: &[u8; NONCE_BYTES], index: u32) -> Block {
    let mut block = [0; 16];
    block[0] = 2; // q - 1 for the three-byte counter field.
    block[1..13].copy_from_slice(nonce);
    block[13..].copy_from_slice(&index.to_be_bytes()[1..]);
    block
}

fn first_block(nonce: &[u8; NONCE_BYTES], aad: bool, size: usize) -> Block {
    let mut block = counter(nonce, size as u32);
    block[0] = 0x3a | if aad { 0x40 } else { 0 };
    block
}

fn xor_into(left: &mut [u8], right: &[u8]) {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= *right;
    }
}

fn absorb<C: BlockCipherEncrypt<BlockSize = U16>>(cipher: &C, state: &mut Block, block: &[u8]) {
    // A short final block is padded with zeroes, which leave the tail unchanged.
    xor_into(state, block);
    *state = encrypt(cipher, *state);
}

fn absorb_aad<C: BlockCipherEncrypt<BlockSize = U16>>(cipher: &C, state: &mut Block, aad: &[u8]) {
    if aad.is_empty() {
        return;
    }
    let mut first = [0; 16];
    let width = if aad.len() < 0xff00 {
        first[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        2
    } else {
        // The next encoding, requiring eight length bytes, is outside ABC's AAD limit.
        first[..2].copy_from_slice(&[0xff, 0xfe]);
        first[2..6].copy_from_slice(&(aad.len() as u32).to_be_bytes());
        6
    };

    let head = aad.len().min(16 - width);
    first[width..width + head].copy_from_slice(&aad[..head]);
    absorb(cipher, state, &first);
    for block in aad[head..].chunks(16) {
        absorb(cipher, state, block);
    }
}

fn tag<C: BlockCipherEncrypt<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Block {
    let mut state = encrypt(cipher, first_block(nonce, !aad.is_empty(), plaintext.len()));
    absorb_aad(cipher, &mut state, aad);
    for block in plaintext.chunks(16) {
        absorb(cipher, &mut state, block);
    }
    // Counter zero protects the CBC-MAC and is never used for payload blocks.
    xor_into(&mut state, &encrypt(cipher, counter(nonce, 0)));
    state
}

fn apply_ctr<C: BlockCipherEncrypt<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE_BYTES],
    data: &mut [u8],
) {
    for (index, block) in data.chunks_mut(16).enumerate() {
        xor_into(block, &encrypt(cipher, counter(nonce, index as u32 + 1)));
    }
}

pub(super) fn seal<C: BlockCipherEncrypt<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; TAG_BYTES] {
    let tag = tag(cipher, nonce, aad, data);
    apply_ctr(cipher, nonce, data);
    tag
}

pub(super) fn open<C: BlockCipherEncrypt<BlockSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    scratch: &mut [u8],
    expected: &[u8; TAG_BYTES],
) -> Result<(), Error> {
    apply_ctr(cipher, nonce, scratch);
    let actual = tag(cipher, nonce, aad, scratch);
    if bool::from(actual.as_slice().ct_eq(expected)) {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}
