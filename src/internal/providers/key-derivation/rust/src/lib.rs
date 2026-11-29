#![no_std]
#![forbid(unsafe_code)]

//! Byte-aligned key derivation transcripts for the ABC profile crates.

use core::fmt;
use hmac::{digest::KeyInit, Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::Sha3_256;

pub const MAX_OUTPUT: usize = 0x1fff_ffff;

#[derive(Clone, Copy)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
    Sha3256,
}

impl Hash {
    const fn width(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    const fn block_size(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
            Self::Sha3256 => 136,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    SecretLength,
    OutputLength,
    LabelLength,
    ContextLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SecretLength => "invalid KDF secret length",
            Self::OutputLength => "invalid KDF output length",
            Self::LabelLength => "invalid TLS 1.3 label length",
            Self::ContextLength => "TLS 1.3 context exceeds 255 bytes",
        })
    }
}

impl core::error::Error for Error {}

fn validate(secret: &[u8], output: &[u8]) -> Result<(), Error> {
    if secret.is_empty() {
        return Err(Error::SecretLength);
    }
    if output.is_empty() || output.len() > MAX_OUTPUT {
        return Err(Error::OutputLength);
    }
    Ok(())
}

macro_rules! dispatch {
    ($algorithm:ident, $function:ident, $($args:expr),+ $(,)?) => {
        match $algorithm {
            Hash::Sha256 => $function::<Sha256>($($args),+),
            Hash::Sha384 => $function::<Sha384>($($args),+),
            Hash::Sha512 => $function::<Sha512>($($args),+),
            Hash::Sha3256 => $function::<Sha3_256>($($args),+),
        }
    };
}

macro_rules! dispatch_hmac {
    ($algorithm:ident, $function:ident, $($args:expr),+ $(,)?) => {
        match $algorithm {
            Hash::Sha256 => $function::<Hmac<Sha256>>($($args),+),
            Hash::Sha384 => $function::<Hmac<Sha384>>($($args),+),
            Hash::Sha512 => $function::<Hmac<Sha512>>($($args),+),
            Hash::Sha3256 => $function::<Hmac<Sha3_256>>($($args),+),
        }
    };
}

fn hash_blocks<D: Digest>(prefix: &[u8], suffix: &[u8], info: &[u8], output: &mut [u8]) {
    for (i, chunk) in output.chunks_mut(<D as Digest>::output_size()).enumerate() {
        let mut digest = D::new();
        digest.update(prefix);
        digest.update(((i + 1) as u32).to_be_bytes());
        digest.update(suffix);
        digest.update(info);
        chunk.copy_from_slice(&digest.finalize()[..chunk.len()]);
    }
}

fn hmac_blocks<M: Mac + KeyInit + Clone>(
    key: &[u8],
    secret: &[u8],
    info: &[u8],
    output: &mut [u8],
    width: usize,
) -> Result<(), Error> {
    let seed = <M as Mac>::new_from_slice(key).map_err(|_| Error::SecretLength)?;
    for (i, chunk) in output.chunks_mut(width).enumerate() {
        let mut mac = seed.clone();
        mac.update(&((i + 1) as u32).to_be_bytes());
        mac.update(secret);
        mac.update(info);
        chunk.copy_from_slice(&mac.finalize().into_bytes()[..chunk.len()]);
    }
    Ok(())
}

pub fn counter_hmac(
    algorithm: Hash,
    key: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    validate(key, output)?;
    dispatch_hmac!(
        algorithm,
        hmac_blocks,
        key,
        &[],
        info,
        output,
        algorithm.width()
    )
}

pub fn one_step(
    algorithm: Hash,
    secret: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    validate(secret, output)?;
    dispatch!(algorithm, hash_blocks, &[], secret, info, output);
    Ok(())
}

pub fn one_step_hmac(
    algorithm: Hash,
    secret: &[u8],
    info: &[u8],
    salt: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    validate(secret, output)?;
    let salt = if salt.is_empty() {
        &[0; 136][..algorithm.block_size()]
    } else {
        salt
    };
    dispatch_hmac!(
        algorithm,
        hmac_blocks,
        salt,
        secret,
        info,
        output,
        algorithm.width()
    )
}

pub fn x963(algorithm: Hash, secret: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    validate(secret, output)?;
    dispatch!(algorithm, hash_blocks, secret, &[], info, output);
    Ok(())
}

fn tls_blocks<M: Mac + KeyInit + Clone>(
    secret: &[u8],
    info: &[u8],
    output: &mut [u8],
    width: usize,
) -> Result<(), Error> {
    let seed = <M as Mac>::new_from_slice(secret).map_err(|_| Error::SecretLength)?;
    let mut block = [0; 64];
    let mut previous = &block[..0];
    for (i, chunk) in output.chunks_mut(width).enumerate() {
        let mut mac = seed.clone();
        mac.update(previous);
        mac.update(info);
        mac.update(&[(i + 1) as u8]);
        block[..width].copy_from_slice(&mac.finalize().into_bytes());
        previous = &block[..width];
        chunk.copy_from_slice(&previous[..chunk.len()]);
    }
    Ok(())
}

pub fn tls13_expand_label(
    algorithm: Hash,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    validate(secret, output)?;
    let width = algorithm.width();
    if secret.len() != width {
        return Err(Error::SecretLength);
    }
    if output.len() > 255 * width {
        return Err(Error::OutputLength);
    }
    if !(1..=249).contains(&label.len()) {
        return Err(Error::LabelLength);
    }
    if context.len() > 255 {
        return Err(Error::ContextLength);
    }

    let mut frame = [0; 514];
    frame[..2].copy_from_slice(&(output.len() as u16).to_be_bytes());
    const PREFIX: &[u8; 6] = b"tls13 ";
    frame[2] = (PREFIX.len() + label.len()) as u8;
    frame[3..3 + PREFIX.len()].copy_from_slice(PREFIX);
    let end = 3 + PREFIX.len() + label.len();
    frame[3 + PREFIX.len()..end].copy_from_slice(label);
    frame[end] = context.len() as u8;
    frame[end + 1..end + 1 + context.len()].copy_from_slice(context);
    let info = &frame[..end + 1 + context.len()];
    dispatch_hmac!(algorithm, tls_blocks, secret, info, output, width)
}

pub fn kmac(
    strength: usize,
    key: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    validate(key, output)?;
    if key.len() < strength / 8 {
        return Err(Error::SecretLength);
    }
    abc_sponge::kmac(strength, false, key, context, label, output).map_err(|_| Error::OutputLength)
}
