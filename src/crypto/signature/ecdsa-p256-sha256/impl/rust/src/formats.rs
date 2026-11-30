//! Key format and signature serialization for P-256 consumers.

use super::{Error, PRIVATE_KEY_BYTES, SIGNATURE_BYTES, UNCOMPRESSED_PUBLIC_KEY_BYTES};
use alloc::{string::String, vec::Vec};
use p256::ecdsa::Signature;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::der::{pem::LineEnding, Decode, SecretDocument};
use p256::pkcs8::{
    AssociatedOid, DecodePublicKey, EncodePrivateKey, EncodePublicKey, PrivateKeyInfoRef,
};
use p256::{NistP256, PublicKey, SecretKey};
use sec1::{EcParameters, EcPrivateKey};
use zeroize::Zeroizing;

/// Decode a PKCS #8 private key with the P-256 named-curve parameters.
pub fn private_from_pkcs8_der(encoded: &[u8]) -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, Error> {
    let key_info = PrivateKeyInfoRef::from_der(encoded).map_err(|_| Error::InvalidPrivateKey)?;
    let ec = EcPrivateKey::from_der(key_info.private_key.as_bytes())
        .map_err(|_| Error::InvalidPrivateKey)?;
    if ec.private_key.len() != PRIVATE_KEY_BYTES {
        return Err(Error::InvalidPrivateKey);
    }
    let embedded = key_info.public_key;
    let secret = SecretKey::try_from(key_info).map_err(|_| Error::InvalidPrivateKey)?;
    if let Some(embedded) = embedded {
        let point = embedded.as_bytes().ok_or(Error::InvalidPrivateKey)?;
        if PublicKey::from_sec1_bytes(point).map_err(|_| Error::InvalidPrivateKey)?
            != secret.public_key()
        {
            return Err(Error::InvalidPrivateKey);
        }
    }
    Ok(Zeroizing::new(secret.to_bytes().into()))
}

/// Decode an unencrypted PKCS #8 `PRIVATE KEY` PEM document.
pub fn private_from_pkcs8_pem(encoded: &str) -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, Error> {
    let (label, document) =
        SecretDocument::from_pem(encoded).map_err(|_| Error::InvalidPrivateKey)?;
    if label != "PRIVATE KEY" {
        return Err(Error::InvalidPrivateKey);
    }
    private_from_pkcs8_der(document.as_bytes())
}

/// Decode a standalone SEC 1 ECPrivateKey with explicit P-256 curve parameters.
pub fn private_from_sec1_der(encoded: &[u8]) -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, Error> {
    let key = EcPrivateKey::from_der(encoded).map_err(|_| Error::InvalidPrivateKey)?;
    if key.parameters != Some(EcParameters::NamedCurve(NistP256::OID))
        || key.private_key.len() != PRIVATE_KEY_BYTES
    {
        return Err(Error::InvalidPrivateKey);
    }
    let secret = SecretKey::try_from(key).map_err(|_| Error::InvalidPrivateKey)?;
    Ok(Zeroizing::new(secret.to_bytes().into()))
}

/// Decode a standalone SEC 1 `EC PRIVATE KEY` PEM document.
pub fn private_from_sec1_pem(encoded: &str) -> Result<Zeroizing<[u8; PRIVATE_KEY_BYTES]>, Error> {
    let (label, document) =
        SecretDocument::from_pem(encoded).map_err(|_| Error::InvalidPrivateKey)?;
    if label != "EC PRIVATE KEY" {
        return Err(Error::InvalidPrivateKey);
    }
    private_from_sec1_der(document.as_bytes())
}

/// Encode a raw P-256 private scalar as an unencrypted PKCS #8 DER document.
pub fn private_to_pkcs8_der(
    private: &[u8; PRIVATE_KEY_BYTES],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let secret = SecretKey::from_slice(private).map_err(|_| Error::InvalidPrivateKey)?;
    let der = secret
        .to_pkcs8_der()
        .map_err(|_| Error::InvalidPrivateKey)?;
    Ok(der.to_bytes())
}

/// Encode a raw P-256 private scalar as an unencrypted PKCS #8 PEM document.
pub fn private_to_pkcs8_pem(private: &[u8; PRIVATE_KEY_BYTES]) -> Result<Zeroizing<String>, Error> {
    let secret = SecretKey::from_slice(private).map_err(|_| Error::InvalidPrivateKey)?;
    secret
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| Error::InvalidPrivateKey)
}

/// Decode SubjectPublicKeyInfo DER and return the uncompressed P-256 point.
pub fn public_from_spki_der(encoded: &[u8]) -> Result<[u8; UNCOMPRESSED_PUBLIC_KEY_BYTES], Error> {
    let key = PublicKey::from_public_key_der(encoded).map_err(|_| Error::InvalidPublicKey)?;
    uncompressed(&key)
}

/// Decode a `PUBLIC KEY` PEM document and return the uncompressed P-256 point.
pub fn public_from_spki_pem(encoded: &str) -> Result<[u8; UNCOMPRESSED_PUBLIC_KEY_BYTES], Error> {
    let key = PublicKey::from_public_key_pem(encoded).map_err(|_| Error::InvalidPublicKey)?;
    uncompressed(&key)
}

fn uncompressed(key: &PublicKey) -> Result<[u8; UNCOMPRESSED_PUBLIC_KEY_BYTES], Error> {
    key.to_sec1_point(false)
        .as_bytes()
        .try_into()
        .map_err(|_| Error::InvalidPublicKey)
}

/// Encode a compressed or uncompressed SEC 1 P-256 point as SPKI DER.
pub fn public_to_spki_der(public: &[u8]) -> Result<Vec<u8>, Error> {
    let key = PublicKey::from_sec1_bytes(public).map_err(|_| Error::InvalidPublicKey)?;
    let der = key
        .to_public_key_der()
        .map_err(|_| Error::InvalidPublicKey)?;
    Ok(der.into_vec())
}

/// Decode a canonical DER ECDSA signature into big-endian `r || s`.
pub fn sig_from_der(encoded: &[u8]) -> Result<[u8; SIGNATURE_BYTES], Error> {
    let signature = Signature::from_der(encoded).map_err(|_| Error::InvalidSignature)?;
    if signature.to_der().as_bytes() != encoded {
        return Err(Error::InvalidSignature);
    }
    Ok(signature.to_bytes().into())
}

/// Encode big-endian `r || s` as a canonical DER ECDSA signature.
pub fn sig_to_der(signature: &[u8; SIGNATURE_BYTES]) -> Result<Vec<u8>, Error> {
    let signature = Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
    Ok(signature.to_der().as_bytes().to_vec())
}
