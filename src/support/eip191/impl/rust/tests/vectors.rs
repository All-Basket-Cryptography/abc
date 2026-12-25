//! Reference values from an independent pure-Python Keccak-256 and secp256k1
//! computation with a fixed test key and nonce. The private key is public test
//! data from the web3 documentation and controls nothing of value.

use abc_eip191::{checksum_address, message_digest, recover_address, verify, Error};

const MESSAGE: &[u8] = b"Some data";
const ADDRESS: &str = "2c7536e3605d9c16a7a3d7b1898e529396a65c23";
const DIGEST: &str = "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655";
const SIGNATURE: &str = concat!(
    "085fe2ca7a5758957ea811bd8e743d9cee6bc20072f1470a888c43a1091a8e8b",
    "1d7ad96df8331633f690504d3a79fbb26872b32ab873f06e95dbea32ff1e05e6",
    "1b",
);
/// The same signature with `s` replaced by `n - s` and the parity flipped.
const HIGH_S: &str = concat!(
    "085fe2ca7a5758957ea811bd8e743d9cee6bc20072f1470a888c43a1091a8e8b",
    "e285269207cce9cc096fafb2c586044c523c29bbf6d4afcd29f67459d1183b5b",
    "1c",
);

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn recovers_the_reference_signer() {
    assert_eq!(message_digest(MESSAGE), hex(DIGEST));
    assert_eq!(recover_address(MESSAGE, &hex(SIGNATURE)), Ok(hex(ADDRESS)));
    assert_eq!(verify(&hex(ADDRESS), MESSAGE, &hex(SIGNATURE)), Ok(()));
}

#[test]
fn accepts_both_spellings_of_the_recovery_byte() {
    let mut signature: [u8; 65] = hex(SIGNATURE);
    signature[64] -= 27;
    assert_eq!(recover_address(MESSAGE, &signature), Ok(hex(ADDRESS)));
    for v in [2, 26, 29, 54, 255] {
        signature[64] = v;
        assert_eq!(
            recover_address(MESSAGE, &signature),
            Err(Error::InvalidRecoveryId)
        );
    }
}

#[test]
fn rejects_another_message_signer_or_high_s() {
    assert_eq!(
        verify(&hex(ADDRESS), b"Some datA", &hex(SIGNATURE)),
        Err(Error::SignerMismatch)
    );
    assert_eq!(
        verify(&[0; 20], MESSAGE, &hex(SIGNATURE)),
        Err(Error::SignerMismatch)
    );
    assert_eq!(
        recover_address(MESSAGE, &hex(HIGH_S)),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        recover_address(MESSAGE, &[0; 65]),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn writes_eip55_checksum_addresses() {
    // Examples from EIP-55.
    for expected in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        let address: [u8; 20] = hex(&expected[2..].to_ascii_lowercase());
        assert_eq!(checksum_address(&address), expected.as_bytes());
    }
}
