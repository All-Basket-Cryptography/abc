use abc_x509::{
    parse_certificate, parse_certificate_pem, Certificate, Error, IssuerPublicKey, RsaPkcs1Hash,
    SignatureAlgorithm,
};
use der::asn1::{Any, SequenceRef};
use der::{Decode, Encode, Reader, SliceReader, Tag};

const P256_ISSUER: &str = include_str!("fixtures/p256-issuer.pem");
const P256_LEAF: &str = include_str!("fixtures/p256-leaf.pem");
const P384_ISSUER: &str = include_str!("fixtures/p384-issuer.pem");
const P384_LEAF: &str = include_str!("fixtures/p384-leaf.pem");
const ED25519_ISSUER: &str = include_str!("fixtures/ed25519-issuer.pem");
const ED25519_LEAF: &str = include_str!("fixtures/ed25519-leaf.pem");
const RSA_ISSUER: &str = include_str!("fixtures/rsa-issuer.pem");
const RSA_SHA256_LEAF: &str = include_str!("fixtures/rsa-sha256-leaf.pem");
const RSA_SHA384_LEAF: &str = include_str!("fixtures/rsa-sha384-leaf.pem");
const RSA_SHA512_LEAF: &str = include_str!("fixtures/rsa-sha512-leaf.pem");
const RSA_PSS_LEAF: &str = include_str!("fixtures/rsa-pss-leaf.pem");

fn der(pem: &str) -> Vec<u8> {
    der::pem::decode_vec(pem.as_bytes()).unwrap().1
}

fn verify_fixture(
    pem: &str,
    algorithm: SignatureAlgorithm,
    key: IssuerPublicKey<'_>,
) -> Certificate {
    let bytes = der(pem);
    let certificate = parse_certificate_pem(pem).unwrap();
    let binary = parse_certificate(&bytes).unwrap();
    assert_eq!(certificate.signature_algorithm(), Ok(algorithm));
    assert_eq!(certificate.tbs_der(), fields(&bytes)[0]);
    assert_eq!(certificate.tbs_der(), binary.tbs_der());
    assert_eq!(certificate.verify_signature(key), Ok(()));
    assert_eq!(binary.verify_signature(key), Ok(()));
    certificate
}

#[test]
fn verifies_independent_ecdsa_certificates_and_extracts_metadata() {
    let issuer = parse_certificate_pem(P256_ISSUER).unwrap();
    let p256 = issuer.public_key_p256().unwrap();
    let leaf = verify_fixture(
        P256_LEAF,
        SignatureAlgorithm::EcdsaSha256,
        IssuerPublicKey::P256(&p256),
    );
    assert_eq!(leaf.subject(), "CN=ABC test leaf");
    assert_eq!(leaf.issuer(), issuer.subject());
    assert_eq!(leaf.validity(), (1_577_836_800, 1_609_459_200));
    let subject_key = leaf.public_key_p256().unwrap();
    assert_eq!(
        leaf.verify_signature(IssuerPublicKey::P256(&subject_key)),
        Err(Error::InvalidSignature),
    );
    assert_eq!(
        leaf.public_key_p384(),
        Err(Error::UnsupportedPublicKeyAlgorithm)
    );

    let issuer = parse_certificate_pem(P384_ISSUER).unwrap();
    let p384 = issuer.public_key_p384().unwrap();
    verify_fixture(
        P384_LEAF,
        SignatureAlgorithm::EcdsaSha384,
        IssuerPublicKey::P384(&p384),
    );
    assert_eq!(
        leaf.verify_signature(IssuerPublicKey::P384(&p384)),
        Err(Error::IssuerKeyMismatch)
    );
}

#[test]
fn verifies_rsa_and_ed25519_certificates_independent_of_the_subject_key_type() {
    let issuer = parse_certificate_pem(RSA_ISSUER).unwrap();
    let key = issuer.public_key_rsa().unwrap();
    assert_eq!(key.modulus.len(), 256);
    assert_eq!(key.exponent, &[1, 0, 1]);
    for (pem, hash) in [
        (RSA_SHA256_LEAF, RsaPkcs1Hash::Sha256),
        (RSA_SHA384_LEAF, RsaPkcs1Hash::Sha384),
        (RSA_SHA512_LEAF, RsaPkcs1Hash::Sha512),
    ] {
        let cert = verify_fixture(
            pem,
            SignatureAlgorithm::RsaPkcs1(hash),
            IssuerPublicKey::Rsa(key),
        );
        assert!(cert.public_key_p256().is_ok());
    }
    let unsupported = parse_certificate_pem(RSA_PSS_LEAF).unwrap();
    assert_eq!(
        unsupported.verify_signature(IssuerPublicKey::Rsa(key)),
        Err(Error::UnsupportedSignatureAlgorithm),
    );

    let issuer = parse_certificate_pem(ED25519_ISSUER).unwrap();
    let key = issuer.public_key_ed25519().unwrap();
    let leaf = verify_fixture(
        ED25519_LEAF,
        SignatureAlgorithm::Ed25519,
        IssuerPublicKey::Ed25519(&key),
    );
    assert_eq!(
        leaf.public_key_ed25519(),
        Err(Error::UnsupportedPublicKeyAlgorithm)
    );
}

fn replace(bytes: &mut [u8], original: &[u8], replacement: &[u8]) {
    assert_eq!(original.len(), replacement.len());
    let offset = bytes
        .windows(original.len())
        .position(|window| window == original)
        .unwrap();
    bytes[offset..offset + original.len()].copy_from_slice(replacement);
}

#[test]
fn tampering_with_the_original_tbs_or_signature_fails() {
    let issuer = parse_certificate_pem(P256_ISSUER).unwrap();
    let key = issuer.public_key_p256().unwrap();
    let public = IssuerPublicKey::P256(&key);
    let mut bytes = der(P256_LEAF);
    replace(&mut bytes, b"ABC test leaf", b"ABC test edit");
    let tampered = parse_certificate(&bytes).unwrap();
    assert_eq!(tampered.subject(), "CN=ABC test edit");
    assert_eq!(
        tampered.verify_signature(public),
        Err(Error::InvalidSignature)
    );

    let mut bytes = der(P256_LEAF);
    *bytes.last_mut().unwrap() ^= 1;
    let tampered = parse_certificate(&bytes).unwrap();
    assert_eq!(
        tampered.verify_signature(public),
        Err(Error::InvalidSignature)
    );
}

fn fields(bytes: &[u8]) -> [&[u8]; 3] {
    let body = <&SequenceRef>::from_der(bytes).unwrap().as_bytes();
    let mut reader = SliceReader::new(body).unwrap();
    std::array::from_fn(|_| reader.tlv_bytes().unwrap())
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    Any::new(Tag::Sequence, parts.concat())
        .unwrap()
        .to_der()
        .unwrap()
}

fn replace_algorithms(bytes: &[u8], inner: Option<&[u8]>, outer: &[u8]) -> Vec<u8> {
    let [tbs, _, signature] = fields(bytes);
    if let Some(inner) = inner {
        let tbs_fields = <&SequenceRef>::from_der(tbs).unwrap().as_bytes();
        let mut reader = SliceReader::new(tbs_fields).unwrap();
        let version = reader.tlv_bytes().unwrap();
        let serial = reader.tlv_bytes().unwrap();
        let original = reader.tlv_bytes().unwrap();
        let rest = &tbs_fields[version.len() + serial.len() + original.len()..];
        sequence(&[&sequence(&[version, serial, inner, rest]), outer, signature])
    } else {
        sequence(&[tbs, outer, signature])
    }
}

#[test]
fn rejects_inconsistent_algorithms_and_checks_algorithm_specific_parameters() {
    const NULL: &[u8] = &[5, 0];
    const ECDSA_SHA256_OID: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    const ECDSA_SHA384_OID: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3];
    const ED25519_OID: &[u8] = &[6, 3, 0x2b, 0x65, 0x70];
    const RSA_SHA256_OID: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
    let mismatch = replace_algorithms(&der(P256_LEAF), None, &sequence(&[ECDSA_SHA384_OID]));
    assert!(matches!(
        parse_certificate(&mismatch),
        Err(Error::InconsistentSignatureAlgorithm)
    ));
    for (pem, oid) in [(P256_LEAF, ECDSA_SHA256_OID), (ED25519_LEAF, ED25519_OID)] {
        let with_null = sequence(&[oid, NULL]);
        let modified = replace_algorithms(&der(pem), Some(&with_null), &with_null);
        let cert = parse_certificate(&modified).unwrap();
        assert_eq!(
            cert.signature_algorithm(),
            Err(Error::InvalidSignatureParameters)
        );
    }

    let rsa = der(RSA_SHA256_LEAF);
    let absent = sequence(&[RSA_SHA256_OID]);
    assert!(matches!(
        parse_certificate(&replace_algorithms(&rsa, None, &absent)),
        Err(Error::InconsistentSignatureAlgorithm),
    ));
    let modified = replace_algorithms(&rsa, Some(&absent), &absent);
    let cert = parse_certificate(&modified).unwrap();
    assert_eq!(
        cert.signature_algorithm(),
        Ok(SignatureAlgorithm::RsaPkcs1(RsaPkcs1Hash::Sha256))
    );

    let integer = sequence(&[RSA_SHA256_OID, &[2, 1, 0]]);
    let modified = replace_algorithms(&rsa, Some(&integer), &integer);
    assert_eq!(
        parse_certificate(&modified).unwrap().signature_algorithm(),
        Err(Error::InvalidSignatureParameters),
    );
}

#[test]
fn rejects_truncated_or_trailed_der_wrong_pem_label_and_reversed_validity() {
    let mut bytes = der(P256_LEAF);
    assert!(matches!(
        parse_certificate(&bytes[..bytes.len() - 1]),
        Err(Error::InvalidCertificate)
    ));
    bytes.push(0);
    assert!(matches!(
        parse_certificate(&bytes),
        Err(Error::InvalidCertificate)
    ));
    let pem = P256_LEAF.replace("CERTIFICATE", "PUBLIC KEY");
    assert!(matches!(
        parse_certificate_pem(&pem),
        Err(Error::InvalidCertificate)
    ));
    assert!(matches!(
        parse_certificate_pem(&format!("{P256_LEAF}{P256_LEAF}")),
        Err(Error::InvalidCertificate),
    ));

    let mut bytes = der(P256_LEAF);
    replace(&mut bytes, b"200101000000Z", b"220101000000Z");
    assert!(matches!(
        parse_certificate(&bytes),
        Err(Error::InvalidValidity)
    ));
}
