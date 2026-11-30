#![no_std]
#![forbid(unsafe_code)]

//! XChaCha20 and XChaCha20-Poly1305 with a 24-byte nonce.

extern crate alloc;

use abc_chacha20::BLOCK_BYTES;
use abc_chacha20_poly1305 as ietf_aead;
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub use abc_chacha20::KEY_BYTES;
pub use ietf_aead::TAG_BYTES;
pub const NONCE_BYTES: usize = 24;
pub const MAX_INPUT_BYTES: usize = 0x7fff_ffff;
pub const MAX_PLAINTEXT_BYTES: usize = MAX_INPUT_BYTES - TAG_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InputTooLong,
    CounterExhausted,
    AuthenticationFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InputTooLong => "XChaCha input exceeds the one-shot size limit",
            Self::CounterExhausted => "XChaCha20 would exhaust its 32-bit block counter",
            Self::AuthenticationFailed => "XChaCha20-Poly1305 authentication failed",
        })
    }
}

impl core::error::Error for Error {}

impl From<ietf_aead::Error> for Error {
    fn from(error: ietf_aead::Error) -> Self {
        match error {
            ietf_aead::Error::MessageTooLong => Self::InputTooLong,
            ietf_aead::Error::AuthenticationFailed => Self::AuthenticationFailed,
        }
    }
}

const SUBKEY_LANES: [usize; 8] = [0, 1, 2, 3, 12, 13, 14, 15];

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], [a, b, c, d]: [usize; 4]) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn hchacha20(key: &[u8; KEY_BYTES], prefix: &[u8; 16]) -> Zeroizing<[u8; KEY_BYTES]> {
    let mut state = Zeroizing::new([0u32; 16]);
    state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for (word, bytes) in state[4..].iter_mut().zip(
        key.as_chunks::<4>()
            .0
            .iter()
            .chain(prefix.as_chunks::<4>().0),
    ) {
        *word = u32::from_le_bytes(*bytes);
    }
    for _ in 0..10 {
        quarter_round(&mut state, [0, 4, 8, 12]);
        quarter_round(&mut state, [1, 5, 9, 13]);
        quarter_round(&mut state, [2, 6, 10, 14]);
        quarter_round(&mut state, [3, 7, 11, 15]);
        quarter_round(&mut state, [0, 5, 10, 15]);
        quarter_round(&mut state, [1, 6, 11, 12]);
        quarter_round(&mut state, [2, 7, 8, 13]);
        quarter_round(&mut state, [3, 4, 9, 14]);
    }
    let mut subkey = Zeroizing::new([0; KEY_BYTES]);
    for (bytes, word) in subkey.chunks_exact_mut(4).zip(SUBKEY_LANES) {
        bytes.copy_from_slice(&state[word].to_le_bytes());
    }
    subkey
}

fn derive(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
) -> (Zeroizing<[u8; KEY_BYTES]>, [u8; ietf_aead::NONCE_BYTES]) {
    let (prefix, tail) = nonce.split_first_chunk::<16>().expect("fixed nonce width");
    let mut ietf_nonce = [0; ietf_aead::NONCE_BYTES];
    ietf_nonce[4..].copy_from_slice(tail);
    (hchacha20(key, prefix), ietf_nonce)
}

fn validate_stream(counter: u32, length: usize) -> Result<(), Error> {
    if length > MAX_INPUT_BYTES {
        return Err(Error::InputTooLong);
    }
    let available_blocks = u64::from(u32::MAX - counter) + 1;
    if length.div_ceil(BLOCK_BYTES) as u64 > available_blocks {
        return Err(Error::CounterExhausted);
    }
    Ok(())
}

fn validate_aead(aad: usize, data: usize, data_limit: usize) -> Result<(), Error> {
    if aad > MAX_INPUT_BYTES || data > data_limit {
        return Err(Error::InputTooLong);
    }
    Ok(())
}

/// Apply the unauthenticated stream from the supplied block counter.
pub fn xor(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    counter: u32,
    input: &[u8],
) -> Result<Vec<u8>, Error> {
    validate_stream(counter, input.len())?;
    let (subkey, ietf_nonce) = derive(key, nonce);
    let mut output = input.to_vec();
    abc_chacha20::apply_keystream(&subkey, &ietf_nonce, counter, &mut output)
        .map_err(|_| Error::CounterExhausted)?;
    Ok(output)
}

/// Return ciphertext followed by the full 16-byte authentication tag.
pub fn seal(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    validate_aead(aad.len(), plaintext.len(), MAX_PLAINTEXT_BYTES)?;
    let mut packet = Vec::with_capacity(plaintext.len() + TAG_BYTES);
    packet.extend_from_slice(plaintext);
    let tag = seal_validated(key, nonce, aad, &mut packet)?;
    packet.extend_from_slice(&tag);
    Ok(packet)
}

/// Replace plaintext with ciphertext and return the detached 16-byte tag.
/// Callers must allocate a unique nonce for each encryption under this key.
pub fn seal_in_place(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    validate_aead(aad.len(), plaintext.len(), MAX_PLAINTEXT_BYTES)?;
    seal_validated(key, nonce, aad, plaintext)
}

fn seal_validated(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    let (subkey, ietf_nonce) = derive(key, nonce);
    Ok(ietf_aead::seal_in_place(
        &subkey,
        &ietf_nonce,
        aad,
        plaintext,
    )?)
}

/// Return owned plaintext only when the full combined packet authenticates.
pub fn open(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    packet: &[u8],
) -> Result<Vec<u8>, Error> {
    validate_aead(aad.len(), packet.len(), MAX_INPUT_BYTES)?;
    let (ciphertext, tag) = packet
        .split_last_chunk::<TAG_BYTES>()
        .ok_or(Error::AuthenticationFailed)?;
    let (subkey, ietf_nonce) = derive(key, nonce);
    let mut output = ciphertext.to_vec();
    ietf_aead::open_in_place(&subkey, &ietf_nonce, aad, &mut output, tag)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_hchacha20_subkey_and_nonce_layout() {
        let key = core::array::from_fn(|i| i as u8);
        let mut nonce = [
            0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        nonce[16..].copy_from_slice(&[0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7]);
        let (subkey, tail) = derive(&key, &nonce);
        assert_eq!(
            *subkey,
            [
                0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
                0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
                0x26, 0xd3, 0xec, 0xdc,
            ]
        );
        assert_eq!(
            tail,
            [0, 0, 0, 0, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7]
        );
    }

    #[test]
    fn stream_and_aead_admit_exact_limits() {
        assert_eq!(validate_stream(0, MAX_INPUT_BYTES), Ok(()));
        assert_eq!(
            validate_stream(0, MAX_INPUT_BYTES + 1),
            Err(Error::InputTooLong)
        );
        assert_eq!(validate_stream(u32::MAX, 0), Ok(()));
        assert_eq!(validate_stream(u32::MAX, 64), Ok(()));
        assert_eq!(validate_stream(u32::MAX, 65), Err(Error::CounterExhausted));
        assert_eq!(
            validate_aead(MAX_INPUT_BYTES, MAX_PLAINTEXT_BYTES, MAX_PLAINTEXT_BYTES),
            Ok(())
        );
        assert_eq!(
            validate_aead(MAX_INPUT_BYTES + 1, 0, MAX_PLAINTEXT_BYTES),
            Err(Error::InputTooLong)
        );
        assert_eq!(
            validate_aead(0, MAX_PLAINTEXT_BYTES + 1, MAX_PLAINTEXT_BYTES),
            Err(Error::InputTooLong)
        );
    }
}
