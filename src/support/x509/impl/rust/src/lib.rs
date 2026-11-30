#![no_std]
#![forbid(unsafe_code)]

//! X.509 certificate parsing and verification with an explicit issuer public key.

extern crate alloc;

use alloc::{string::String, string::ToString, vec::Vec};
use core::fmt;
use der::asn1::{ObjectIdentifier, SequenceRef, UintRef};
use der::{Decode, Reader, Sequence, SliceReader};
use p256::elliptic_curve::sec1::ToSec1Point;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use x509_cert::SubjectPublicKeyInfo;

pub use abc_rsa_pkcs1_v1_5::Hash as RsaPkcs1Hash;

const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidCertificate,
    InvalidValidity,
    InvalidPublicKey,
    UnsupportedPublicKeyAlgorithm,
    InconsistentSignatureAlgorithm,
    UnsupportedSignatureAlgorithm,
    InvalidSignatureParameters,
    IssuerKeyMismatch,
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCertificate => "invalid X.509 certificate encoding",
            Self::InvalidValidity => "invalid X.509 validity interval",
            Self::InvalidPublicKey => "invalid X.509 public key",
            Self::UnsupportedPublicKeyAlgorithm => "unsupported X.509 public key algorithm",
            Self::InconsistentSignatureAlgorithm => "X.509 signature algorithm identifiers differ",
            Self::UnsupportedSignatureAlgorithm => {
                "unsupported X.509 certificate signature algorithm"
            }
            Self::InvalidSignatureParameters => "invalid X.509 signature algorithm parameters",
            Self::IssuerKeyMismatch => {
                "issuer public key type does not match the signature algorithm"
            }
            Self::InvalidSignature => "X.509 certificate signature verification failed",
        })
    }
}

impl core::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    EcdsaSha256,
    EcdsaSha384,
    RsaPkcs1(RsaPkcs1Hash),
    Ed25519,
}

/// SPKI algorithm and optional EC named-curve identifier recorded in the certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKeyAlgorithm {
    pub oid: ObjectIdentifier,
    pub named_curve: Option<ObjectIdentifier>,
}

/// RSA public-key values as unsigned big-endian integers without sign padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RsaPublicKey<'a> {
    pub modulus: &'a [u8],
    pub exponent: &'a [u8],
}

/// An explicit issuer public key. P-256 and P-384 use uncompressed SEC 1 points.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerPublicKey<'a> {
    P256(&'a [u8; 65]),
    P384(&'a [u8; 97]),
    Rsa(RsaPublicKey<'a>),
    Ed25519(&'a [u8; 32]),
}

#[derive(Sequence)]
struct RsaPublicKeyDer<'a> {
    modulus: UintRef<'a>,
    exponent: UintRef<'a>,
}

/// A parsed certificate and its original signed DER value.
#[derive(Debug)]
pub struct Certificate {
    parsed: x509_cert::Certificate,
    tbs_der: Vec<u8>,
}

impl Certificate {
    pub fn subject(&self) -> String {
        self.parsed.tbs_certificate().subject().to_string()
    }

    pub fn issuer(&self) -> String {
        self.parsed.tbs_certificate().issuer().to_string()
    }

    /// The inclusive validity bounds, expressed in Unix seconds.
    pub fn validity(&self) -> (u64, u64) {
        let validity = self.parsed.tbs_certificate().validity();
        (
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs(),
        )
    }

    /// Original complete DER TLV encoding of `TBSCertificate`.
    pub fn tbs_der(&self) -> &[u8] {
        &self.tbs_der
    }

    pub fn signature_algorithm(&self) -> Result<SignatureAlgorithm, Error> {
        use SignatureAlgorithm::*;
        let identifier = self.parsed.signature_algorithm();
        let (algorithm, permits_null) = match identifier.oid {
            ECDSA_SHA256 => (EcdsaSha256, false),
            ECDSA_SHA384 => (EcdsaSha384, false),
            RSA_SHA256 => (RsaPkcs1(RsaPkcs1Hash::Sha256), true),
            RSA_SHA384 => (RsaPkcs1(RsaPkcs1Hash::Sha384), true),
            RSA_SHA512 => (RsaPkcs1(RsaPkcs1Hash::Sha512), true),
            ED25519 => (Ed25519, false),
            _ => return Err(Error::UnsupportedSignatureAlgorithm),
        };
        if identifier
            .parameters
            .as_ref()
            .is_some_and(|parameters| !permits_null || !parameters.is_null())
        {
            return Err(Error::InvalidSignatureParameters);
        }
        Ok(algorithm)
    }

    /// Verify the certificate signature over the original `TBSCertificate` bytes.
    /// A successful result authenticates those bytes under the supplied key.
    pub fn verify_signature(&self, issuer: IssuerPublicKey<'_>) -> Result<(), Error> {
        use SignatureAlgorithm::*;
        let algorithm = self.signature_algorithm()?;
        let signature = self
            .parsed
            .signature()
            .as_bytes()
            .ok_or(Error::InvalidSignature)?;
        let tbs = self.tbs_der();
        let verified = match (algorithm, issuer) {
            (EcdsaSha256, IssuerPublicKey::P256(key)) => {
                let raw = abc_ecdsa_p256_sha256::sig_from_der(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                abc_ecdsa_p256_sha256::verify(key, tbs, &raw).is_ok()
            }
            (EcdsaSha384, IssuerPublicKey::P384(key)) => {
                abc_ecdsa_p384_sha384::verify_der(key, tbs, signature)
            }
            (Ed25519, IssuerPublicKey::Ed25519(key)) => {
                let signature = signature.try_into().map_err(|_| Error::InvalidSignature)?;
                abc_ed25519::verify_strict(key, tbs, signature).is_ok()
            }
            (RsaPkcs1(hash), IssuerPublicKey::Rsa(key)) => {
                abc_rsa_pkcs1_v1_5::verify(key.modulus, key.exponent, hash, tbs, signature)
            }
            _ => return Err(Error::IssuerKeyMismatch),
        };
        verified.then_some(()).ok_or(Error::InvalidSignature)
    }

    pub fn public_key_algorithm(&self) -> PublicKeyAlgorithm {
        let algorithm = &self.spki().algorithm;
        PublicKeyAlgorithm {
            oid: algorithm.oid,
            named_curve: if algorithm.oid == EC_PUBLIC_KEY {
                algorithm
                    .parameters
                    .as_ref()
                    .and_then(|parameter| parameter.decode_as().ok())
            } else {
                None
            },
        }
    }

    /// Extract a validated P-256 key as an uncompressed SEC 1 point.
    pub fn public_key_p256(&self) -> Result<[u8; 65], Error> {
        let point = self.ec_point(P256)?;
        let key = p256::PublicKey::from_sec1_bytes(point).map_err(|_| Error::InvalidPublicKey)?;
        key.to_sec1_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)
    }

    /// Extract a validated P-384 key as an uncompressed SEC 1 point.
    pub fn public_key_p384(&self) -> Result<[u8; 97], Error> {
        let point = self.ec_point(P384)?;
        let key = p384::PublicKey::from_sec1_bytes(point).map_err(|_| Error::InvalidPublicKey)?;
        key.to_encoded_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)
    }

    pub fn public_key_rsa(&self) -> Result<RsaPublicKey<'_>, Error> {
        let algorithm = &self.spki().algorithm;
        if algorithm.oid != RSA_ENCRYPTION
            || algorithm
                .parameters
                .as_ref()
                .is_some_and(|parameter| !parameter.is_null())
        {
            return Err(Error::UnsupportedPublicKeyAlgorithm);
        }
        let key =
            RsaPublicKeyDer::from_der(self.key_bytes()?).map_err(|_| Error::InvalidPublicKey)?;
        Ok(RsaPublicKey {
            modulus: key.modulus.as_bytes(),
            exponent: key.exponent.as_bytes(),
        })
    }

    pub fn public_key_ed25519(&self) -> Result<[u8; 32], Error> {
        let algorithm = &self.spki().algorithm;
        if algorithm.oid != ED25519 || algorithm.parameters.is_some() {
            return Err(Error::UnsupportedPublicKeyAlgorithm);
        }
        let key = self
            .key_bytes()?
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)?;
        abc_ed25519::validate_public_key(&key).map_err(|_| Error::InvalidPublicKey)?;
        Ok(key)
    }

    fn spki(&self) -> &SubjectPublicKeyInfo {
        self.parsed.tbs_certificate().subject_public_key_info()
    }

    fn key_bytes(&self) -> Result<&[u8], Error> {
        self.spki()
            .subject_public_key
            .as_bytes()
            .ok_or(Error::InvalidPublicKey)
    }

    fn ec_point(&self, curve: ObjectIdentifier) -> Result<&[u8], Error> {
        let algorithm = self.public_key_algorithm();
        if algorithm.oid != EC_PUBLIC_KEY || algorithm.named_curve != Some(curve) {
            return Err(Error::UnsupportedPublicKeyAlgorithm);
        }
        self.key_bytes()
    }
}

/// Parse a single DER certificate and retain the exact signed bytes.
pub fn parse_certificate(encoded: &[u8]) -> Result<Certificate, Error> {
    let parsed =
        x509_cert::Certificate::from_der(encoded).map_err(|_| Error::InvalidCertificate)?;
    let tbs = parsed.tbs_certificate();
    if tbs.signature() != parsed.signature_algorithm() {
        return Err(Error::InconsistentSignatureAlgorithm);
    }
    let validity = tbs.validity();
    if validity.not_before.to_unix_duration() > validity.not_after.to_unix_duration() {
        return Err(Error::InvalidValidity);
    }
    let sequence = <&SequenceRef>::from_der(encoded).map_err(|_| Error::InvalidCertificate)?;
    let mut reader =
        SliceReader::new(sequence.as_bytes()).map_err(|_| Error::InvalidCertificate)?;
    let tbs_der = reader
        .tlv_bytes()
        .map_err(|_| Error::InvalidCertificate)?
        .to_vec();
    Ok(Certificate { parsed, tbs_der })
}

/// Parse a single PEM certificate with the `CERTIFICATE` label.
pub fn parse_certificate_pem(encoded: &str) -> Result<Certificate, Error> {
    let (label, der) =
        der::pem::decode_vec(encoded.as_bytes()).map_err(|_| Error::InvalidCertificate)?;
    if label != "CERTIFICATE" {
        return Err(Error::InvalidCertificate);
    }
    parse_certificate(&der)
}
