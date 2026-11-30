#![no_std]
#![forbid(unsafe_code)]

//! Public verification dispatch for the fixed RSA and ECDSA profiles.

use p256::ecdsa::signature::hazmat::PrehashVerifier as PrehashVerifierV3;
use p384::ecdsa::signature::hazmat::PrehashVerifier as PrehashVerifierV2;
use ring::signature as rsa;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Digest selections for RSA PKCS #1 v1.5 protocol verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaPkcs1Hash {
    Sha256,
    Sha384,
    Sha512,
}

pub fn p384_signature_from_der(encoded: &[u8]) -> Option<[u8; 96]> {
    let signature = p384::ecdsa::Signature::from_der(encoded).ok()?;
    if signature.to_der().as_bytes() != encoded {
        return None;
    }
    let bytes = signature.to_bytes();
    bytes[..].try_into().ok()
}

/// Verify an RSA PKCS #1 v1.5 signature with a 2048–4096-bit public modulus.
/// The integers are unsigned big endian and the exponent must be 65537.
pub fn verify_rsa_pkcs1(
    modulus: &[u8],
    exponent: &[u8],
    hash: RsaPkcs1Hash,
    message: &[u8],
    signature: &[u8],
) -> bool {
    if !(256..=512).contains(&modulus.len())
        || signature.len() != modulus.len()
        || exponent != [1, 0, 1]
        || modulus[0] == 0
        || modulus[modulus.len() - 1] & 1 == 0
        || modulus.len() * 8 - (modulus[0].leading_zeros() as usize) < 2048
        || message.len() > i32::MAX as usize
    {
        return false;
    }

    let parameters = match hash {
        RsaPkcs1Hash::Sha256 => &rsa::RSA_PKCS1_2048_8192_SHA256,
        RsaPkcs1Hash::Sha384 => &rsa::RSA_PKCS1_2048_8192_SHA384,
        RsaPkcs1Hash::Sha512 => &rsa::RSA_PKCS1_2048_8192_SHA512,
    };
    verify_rsa_parameters(parameters, modulus, message, signature)
}

pub fn verify(profile: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if message.len() > i32::MAX as usize {
        return false;
    }
    if (1..=14).contains(&profile) {
        return verify_rsa(profile, public_key, message, signature);
    }
    let field_width = match profile {
        15..=17 => 48,
        18 => 66,
        19 | 20 => 32,
        _ => return false,
    };
    if public_key.len() != 1 + 2 * field_width
        || public_key[0] != 4
        || signature.len() != 2 * field_width
    {
        return false;
    }
    match profile {
        15 => verify_p384(public_key, &Sha256::digest(message), signature),
        16 => verify_p384(public_key, &Sha384::digest(message), signature),
        17 => verify_p384(public_key, &Sha512::digest(message), signature),
        18 => {
            let (Ok(key), Ok(signature)) = (
                p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                p521::ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify_prehash(&Sha512::digest(message), &signature)
                .is_ok()
        }
        19 => {
            let (Ok(key), Ok(signature)) = (
                k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                k256::ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            // The profile accepts both forms of s. The backend requires low s.
            let signature = signature.normalize_s().unwrap_or(signature);
            key.verify_prehash(&Sha256::digest(message), &signature)
                .is_ok()
        }
        20 => {
            let (Ok(key), Ok(signature)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                p256::ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify_prehash(&Sha384::digest(message), &signature)
                .is_ok()
        }
        _ => false,
    }
}

fn verify_rsa(profile: u8, modulus: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let width = match profile {
        1..=6 => 256,
        7..=12 => 384,
        _ => 512,
    };
    if modulus.len() != width
        || signature.len() != width
        || modulus[0] & 0x80 == 0
        || modulus[width - 1] & 1 == 0
    {
        return false;
    }
    let parameters = match profile {
        1 | 7 | 13 => &rsa::RSA_PKCS1_2048_8192_SHA256,
        2 | 8 => &rsa::RSA_PKCS1_2048_8192_SHA384,
        3 | 9 => &rsa::RSA_PKCS1_2048_8192_SHA512,
        4 | 10 => &rsa::RSA_PSS_2048_8192_SHA256,
        5 | 11 => &rsa::RSA_PSS_2048_8192_SHA384,
        6 | 12 | 14 => &rsa::RSA_PSS_2048_8192_SHA512,
        _ => return false,
    };
    verify_rsa_parameters(parameters, modulus, message, signature)
}

fn verify_rsa_parameters(
    parameters: &rsa::RsaParameters,
    modulus: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    rsa::RsaPublicKeyComponents {
        n: modulus,
        e: &[1, 0, 1],
    }
    .verify(parameters, message, signature)
    .is_ok()
}

fn verify_p384(public_key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key),
        p384::ecdsa::Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify_prehash(digest, &signature).is_ok()
}
