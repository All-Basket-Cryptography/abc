#![no_main]

use aes_gcm::aead::{AeadInOut, KeyInit as AesKeyInit};
use chacha20poly1305::aead::{AeadInPlace, KeyInit as ChaChaKeyInit};
use libfuzzer_sys::fuzz_target;

const HEADER_BYTES: usize = 51;
type Key = [u8; 32];
type Nonce = [u8; 12];
type Tag = [u8; 16];

struct Input<'a> {
    key: Key,
    nonce: Nonce,
    aad: &'a [u8],
    plaintext: &'a [u8],
    tamper: u8,
    offset: usize,
    bit: u8,
}

fuzz_target!(|bytes: &[u8]| {
    // Short inputs still exercise empty plaintext and AAD with padded key material.
    let (prefix, contents) = bytes.split_at(bytes.len().min(HEADER_BYTES));
    let mut header = [0; HEADER_BYTES];
    header[..prefix.len()].copy_from_slice(prefix);
    let aad_length = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let (aad, plaintext) = contents.split_at(aad_length.min(contents.len()));
    let input = Input {
        key: header[6..38].try_into().unwrap(),
        nonce: header[38..50].try_into().unwrap(),
        aad,
        plaintext,
        tamper: header[1] & 3,
        offset: usize::from(u16::from_le_bytes([header[4], header[5]])),
        bit: 1 << (header[50] & 7),
    };

    // One profile per input keeps each iteration bounded. The boot corpus covers both.
    if header[0] & 1 == 0 {
        check(
            input,
            abc_aes256_gcm::seal_in_place,
            abc_aes256_gcm::open_in_place,
            abc_aes256_gcm::Error::AuthenticationFailed,
            |key, nonce, aad, data| {
                aes_gcm::Aes256Gcm::new(key.into())
                    .encrypt_inout_detached(nonce.into(), aad, data.into())
                    .unwrap()
                    .into()
            },
        );
    } else {
        check(
            input,
            abc_chacha20_poly1305::seal_in_place,
            abc_chacha20_poly1305::open_in_place,
            abc_chacha20_poly1305::Error::AuthenticationFailed,
            |key, nonce, aad, data| {
                chacha20poly1305::ChaCha20Poly1305::new(key.into())
                    .encrypt_in_place_detached(nonce.into(), aad, data)
                    .unwrap()
                    .into()
            },
        );
    }
});

fn check<E: core::fmt::Debug + PartialEq>(
    input: Input<'_>,
    seal: impl FnOnce(&Key, &Nonce, &[u8], &mut [u8]) -> Result<Tag, E>,
    open: impl Fn(&Key, &Nonce, &[u8], &mut [u8], &Tag) -> Result<(), E>,
    authentication_failed: E,
    oracle: impl FnOnce(&Key, &Nonce, &[u8], &mut [u8]) -> Tag,
) {
    let Input {
        key,
        nonce,
        aad,
        plaintext,
        tamper,
        offset,
        bit,
    } = input;
    let mut ciphertext = plaintext.to_vec();
    let mut expected_ciphertext = plaintext.to_vec();
    let tag = seal(&key, &nonce, aad, &mut ciphertext).unwrap();
    let expected_tag = oracle(&key, &nonce, aad, &mut expected_ciphertext);
    assert_eq!(ciphertext, expected_ciphertext, "AEAD ciphertext mismatch");
    assert_eq!(tag, expected_tag, "AEAD tag mismatch");

    open(&key, &nonce, aad, &mut expected_ciphertext, &expected_tag).unwrap();
    assert_eq!(
        expected_ciphertext, plaintext,
        "wrong plaintext after opening oracle output"
    );

    // Deliberately change just one authenticated input and preserve the exact
    // buffer supplied to open, including any ciphertext mutation.
    let mut invalid_nonce = nonce;
    let mut invalid_tag = tag;
    let mut invalid_aad;
    let mut aad_to_open = aad;
    match tamper {
        0 => invalid_tag[offset % tag.len()] ^= bit,
        1 => invalid_nonce[offset % nonce.len()] ^= bit,
        2 => {
            invalid_aad = aad.to_vec();
            flip_or_append(&mut invalid_aad, offset, bit);
            aad_to_open = &invalid_aad;
        }
        _ => flip_or_append(&mut ciphertext, offset, bit),
    }
    let original_ciphertext = ciphertext.clone();
    assert_eq!(
        open(
            &key,
            &invalid_nonce,
            aad_to_open,
            &mut ciphertext,
            &invalid_tag
        ),
        Err(authentication_failed),
        "AEAD accepted changed authenticated input",
    );
    assert_eq!(
        ciphertext, original_ciphertext,
        "rejected AEAD modified its input"
    );
}

fn flip_or_append(bytes: &mut Vec<u8>, offset: usize, bit: u8) {
    if bytes.is_empty() {
        bytes.push(bit);
    } else {
        let index = offset % bytes.len();
        bytes[index] ^= bit;
    }
}
