use abc_aead_envelope::{Envelope, Error, Header, Suite, TAG_BYTES};

const PLAINTEXT: &[u8] = b"ABC envelope v1";

// AES-GCM and ChaCha20-Poly1305 vectors come from PyCA cryptography 50.0.2.
// The XChaCha20-Poly1305 vector comes from RustCrypto chacha20poly1305 0.10.1.
// Each uses the byte sequence 0..key length and 0..nonce length.
const AES_128: &str = concat!(
    "414243410101000102030405060708090a0b",
    "d22ee4ee0375813127bd11ef16d541",
    "a540dd09275095913261fb1605328c15",
);
const AES_256: &str = concat!(
    "414243410102000102030405060708090a0b",
    "0640953ba08bb47ee12ee7ee919f49",
    "9964cc3498a92d3a580ffd9b89382c3a",
);
const CHACHA: &str = concat!(
    "414243410103000102030405060708090a0b",
    "c8b94b204c79d325dbec4f96b86b3f",
    "0573258f4740bff3f2a08e2045425301",
);
const XCHACHA: &str = concat!(
    "414243410104000102030405060708090a0b0c0d0e0f1011121314151617",
    "df804c5ff5bcfbcb5f2b56abeb2499",
    "2532fc7f512dc78852b95762e8a14d1c",
);

fn hex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&input[offset..offset + 2], 16).unwrap())
        .collect()
}

fn pack_matches(expected: &[u8], header: &Header, ciphertext: &[u8], tag: &[u8; TAG_BYTES]) {
    let mut packet = vec![0; expected.len()];
    assert_eq!(
        header.encode(ciphertext, tag, &mut packet).unwrap(),
        expected
    );
}

macro_rules! verify_detached_suite {
    ($crypto:ident, $suite:ident, $vector:expr) => {{
        let suite = Suite::$suite;
        let key = core::array::from_fn(|i| i as u8);
        let nonce = core::array::from_fn(|i| i as u8);
        let header = Header::new(suite, &nonce).unwrap();
        let mut ciphertext = PLAINTEXT.to_vec();
        let tag =
            $crypto::seal_in_place(&key, &nonce, header.authenticated_header(), &mut ciphertext)
                .unwrap();
        let packet = hex($vector);
        pack_matches(&packet, &header, &ciphertext, &tag);
        let envelope = Envelope::parse(&packet).unwrap();
        assert_eq!(envelope.suite(), suite);
        let mut decrypted = envelope.ciphertext().to_vec();
        $crypto::open_in_place(
            &key,
            envelope.nonce().try_into().unwrap(),
            envelope.authenticated_header(),
            &mut decrypted,
            envelope.tag(),
        )
        .unwrap();
        assert_eq!(decrypted, PLAINTEXT);
    }};
}

#[test]
fn matches_independent_aes_gcm_and_ietf_chacha20_poly1305_vectors() {
    verify_detached_suite!(abc_aes128_gcm, Aes128Gcm, AES_128);
    verify_detached_suite!(abc_aes256_gcm, Aes256Gcm, AES_256);
    verify_detached_suite!(abc_chacha20_poly1305, ChaCha20Poly1305, CHACHA);
}

#[test]
fn matches_independent_xchacha20_poly1305_vector() {
    let key = core::array::from_fn(|i| i as u8);
    let nonce = core::array::from_fn(|i| i as u8);
    let header = Header::new(Suite::XChaCha20Poly1305, &nonce).unwrap();
    let mut ciphertext = PLAINTEXT.to_vec();
    let tag = abc_xchacha20_poly1305::seal_in_place(
        &key,
        &nonce,
        header.authenticated_header(),
        &mut ciphertext,
    )
    .unwrap();
    let packet = hex(XCHACHA);
    pack_matches(&packet, &header, &ciphertext, &tag);
    let envelope = Envelope::parse(&packet).unwrap();
    assert_eq!(envelope.suite(), Suite::XChaCha20Poly1305);
    assert_eq!(
        abc_xchacha20_poly1305::open(
            &key,
            envelope.nonce().try_into().unwrap(),
            envelope.authenticated_header(),
            envelope.ciphertext_and_tag(),
        )
        .unwrap(),
        PLAINTEXT
    );
}

#[test]
fn suite_byte_is_authenticated_even_when_the_modified_header_parses() {
    let key = core::array::from_fn(|i| i as u8);
    let mut packet = hex(AES_256);
    packet[5] = Suite::Aes128Gcm as u8;
    let envelope = Envelope::parse(&packet).unwrap();
    let mut ciphertext = envelope.ciphertext().to_vec();
    assert_eq!(
        abc_aes256_gcm::open_in_place(
            &key,
            envelope.nonce().try_into().unwrap(),
            envelope.authenticated_header(),
            &mut ciphertext,
            envelope.tag(),
        ),
        Err(abc_aes256_gcm::Error::AuthenticationFailed)
    );
    assert_eq!(ciphertext, envelope.ciphertext());
}

#[test]
fn fixed_nonce_widths_and_empty_ciphertext_round_trip() {
    let cases = [
        (Suite::Aes128Gcm, 1, 12),
        (Suite::Aes256Gcm, 2, 12),
        (Suite::ChaCha20Poly1305, 3, 12),
        (Suite::XChaCha20Poly1305, 4, 24),
    ];
    let nonce = [0x6d; 24];
    let tag = [0xa7; TAG_BYTES];
    for (suite, id, width) in cases {
        let header = Header::new(suite, &nonce[..width]).unwrap();
        assert_eq!(
            &header.authenticated_header()[..6],
            &[b'A', b'B', b'C', b'A', 1, id]
        );
        let mut output = [0; 64];
        let packet = header.encode(&[], &tag, &mut output).unwrap();
        assert_eq!(packet.len(), 6 + width + TAG_BYTES);
        let parsed = Envelope::parse(packet).unwrap();
        assert_eq!(parsed.suite(), suite);
        assert_eq!(parsed.authenticated_header(), &packet[..6 + width]);
        assert_eq!(parsed.nonce(), &nonce[..width]);
        assert!(parsed.ciphertext().is_empty());
        assert_eq!(parsed.tag(), &tag);
        assert_eq!(parsed.ciphertext_and_tag(), &tag);
        for length in 0..packet.len() {
            assert_eq!(Envelope::parse(&packet[..length]), Err(Error::Truncated));
        }
        assert_eq!(
            output[6 + width + TAG_BYTES..],
            [0; 64][6 + width + TAG_BYTES..]
        );
    }
}

#[test]
fn rejects_noncanonical_headers_and_writes_no_partial_envelope() {
    let original = hex(AES_256);
    let mut bad = original.clone();
    bad[0] = 0;
    assert_eq!(Envelope::parse(&bad), Err(Error::InvalidMagic));
    bad[0] = b'A';
    bad[4] = 2;
    assert_eq!(Envelope::parse(&bad), Err(Error::UnsupportedVersion(2)));
    bad[4] = 1;
    bad[5] = 255;
    assert_eq!(Envelope::parse(&bad), Err(Error::UnsupportedSuite(255)));

    assert_eq!(
        Header::new(Suite::Aes256Gcm, &[0; 24]),
        Err(Error::InvalidNonceLength { expected: 12 })
    );
    let header = Header::new(Suite::Aes256Gcm, &[0; 12]).unwrap();
    assert_eq!(header.encoded_len(usize::MAX), Err(Error::LengthOverflow));
    let mut short = [0xa5; 33];
    assert_eq!(
        header.encode(&[], &[0; TAG_BYTES], &mut short),
        Err(Error::OutputTooSmall { needed: 34 })
    );
    assert_eq!(short, [0xa5; 33]);
}
