#![cfg(feature = "formats")]

use abc_ecdsa_p256_sha256::{
    private_from_pkcs8_der, private_from_pkcs8_pem, private_from_sec1_der, private_from_sec1_pem,
    private_to_pkcs8_der, private_to_pkcs8_pem, public_from_spki_der, public_to_spki_der,
    sig_from_der, sig_to_der, Error,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::der::pem::LineEnding;
use p256::pkcs8::der::{Decode, SecretDocument};
use p256::pkcs8::PrivateKeyInfoRef;
use p256::SecretKey;

fn test_key() -> [u8; 32] {
    let mut scalar = [0; 32];
    scalar[31] = 1;
    scalar
}

#[test]
fn interoperable_keys_and_signatures() {
    let key = test_key();
    let provider = SecretKey::from_slice(&key).unwrap();
    let pkcs8 = private_to_pkcs8_der(&key).unwrap();
    assert!(private_from_pkcs8_der(&pkcs8).unwrap().as_ref() == key);
    let pem = private_to_pkcs8_pem(&key).unwrap();
    assert!(private_from_pkcs8_pem(&pem).unwrap().as_ref() == key);

    let sec1 = provider.to_sec1_der().unwrap();
    assert!(private_from_sec1_der(&sec1).unwrap().as_ref() == key);
    let sec1_pem = provider.to_sec1_pem(LineEnding::LF).unwrap();
    assert!(private_from_sec1_pem(&sec1_pem).unwrap().as_ref() == key);
    assert_eq!(
        private_from_pkcs8_pem(&sec1_pem),
        Err(Error::InvalidPrivateKey)
    );

    let compressed = provider.public_key().to_sec1_point(true);
    let spki = public_to_spki_der(compressed.as_bytes()).unwrap();
    let public = public_from_spki_der(&spki).unwrap();
    assert_eq!(public, abc_ecdsa_p256_sha256::public_key(&key).unwrap());

    let signature = abc_ecdsa_p256_sha256::sign(&key, b"public fixture").unwrap();
    let der = sig_to_der(&signature).unwrap();
    let decoded = sig_from_der(&der).unwrap();
    assert_eq!(decoded, signature);
    assert_eq!(
        abc_ecdsa_p256_sha256::verify(&public, b"public fixture", &decoded),
        Ok(())
    );
    assert!(abc_ecdsa_p256_sha256::verify(&public, b"different fixture", &decoded).is_err());
}

#[test]
fn rejects_invalid_key_parameters_and_der_signatures() {
    let key = test_key();
    let pkcs8 = private_to_pkcs8_der(&key).unwrap();
    let info = PrivateKeyInfoRef::from_der(&pkcs8).unwrap();
    let ec = sec1::EcPrivateKey::from_der(info.private_key.as_bytes()).unwrap();
    let parameterless = SecretDocument::encode_msg(&sec1::EcPrivateKey {
        parameters: None,
        ..ec
    })
    .unwrap();
    assert_eq!(
        private_from_sec1_der(parameterless.as_bytes()),
        Err(Error::InvalidPrivateKey)
    );

    let signature = abc_ecdsa_p256_sha256::sign(&key, b"public fixture").unwrap();
    let mut der = sig_to_der(&signature).unwrap();
    der.push(0);
    assert_eq!(sig_from_der(&der), Err(Error::InvalidSignature));
    assert_eq!(
        sig_from_der(&[0x30, 6, 2, 1, 0, 2, 1, 1]),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        sig_from_der(&[0x30, 7, 2, 2, 0, 1, 2, 1, 1]),
        Err(Error::InvalidSignature)
    );
    assert_eq!(sig_to_der(&[0; 64]), Err(Error::InvalidSignature));
    assert_eq!(
        private_to_pkcs8_der(&[0; 32]),
        Err(Error::InvalidPrivateKey)
    );
}

#[cfg(feature = "key-generation")]
#[test]
fn generated_key_can_sign() {
    let private = abc_ecdsa_p256_sha256::generate_private_key().unwrap();
    let message = b"fresh key generation";
    let signature = abc_ecdsa_p256_sha256::sign(&private, message).unwrap();
    let public = abc_ecdsa_p256_sha256::public_key(&private).unwrap();
    assert_eq!(
        abc_ecdsa_p256_sha256::verify(&public, message, &signature),
        Ok(())
    );
}
