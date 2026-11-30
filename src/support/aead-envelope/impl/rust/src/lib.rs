#![no_std]
#![forbid(unsafe_code)]
//! Version 1 AEAD envelope framing. Pass the exact encoded header as AEAD associated data.

use core::fmt;

const MAGIC: [u8; 4] = *b"ABCA";
const PREFIX_BYTES: usize = MAGIC.len() + 2;
const MAX_HEADER_BYTES: usize = PREFIX_BYTES + 24;

pub const VERSION: u8 = 1;
pub const TAG_BYTES: usize = 16;

/// Registered wire suites with fixed nonce widths and full 16-byte tags.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Suite {
    Aes128Gcm = 1,
    Aes256Gcm = 2,
    ChaCha20Poly1305 = 3,
    XChaCha20Poly1305 = 4,
}

impl Suite {
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    const fn header_len(self) -> usize {
        PREFIX_BYTES + self.nonce_len()
    }

    fn from_byte(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Aes128Gcm),
            2 => Ok(Self::Aes256Gcm),
            3 => Ok(Self::ChaCha20Poly1305),
            4 => Ok(Self::XChaCha20Poly1305),
            _ => Err(Error::UnsupportedSuite(value)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u8),
    UnsupportedSuite(u8),
    InvalidNonceLength { expected: usize },
    LengthOverflow,
    OutputTooSmall { needed: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("truncated AEAD envelope"),
            Self::InvalidMagic => formatter.write_str("invalid AEAD envelope magic"),
            Self::UnsupportedVersion(value) => {
                write!(formatter, "unsupported envelope version {value}")
            }
            Self::UnsupportedSuite(value) => {
                write!(formatter, "unsupported envelope suite {value}")
            }
            Self::InvalidNonceLength { expected } => {
                write!(formatter, "expected a {expected}-byte nonce")
            }
            Self::LengthOverflow => formatter.write_str("envelope size exceeds the platform limit"),
            Self::OutputTooSmall { needed } => {
                write!(formatter, "envelope requires {needed} output bytes")
            }
        }
    }
}

impl core::error::Error for Error {}

/// A canonical envelope header built before encrypting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    suite: Suite,
    bytes: [u8; MAX_HEADER_BYTES],
}

impl Header {
    /// Build a header from the suite and the caller's nonce.
    /// The caller ensures nonce uniqueness for the key used with the AEAD.
    pub fn new(suite: Suite, nonce: &[u8]) -> Result<Self, Error> {
        if nonce.len() != suite.nonce_len() {
            return Err(Error::InvalidNonceLength {
                expected: suite.nonce_len(),
            });
        }
        let mut bytes = [0; MAX_HEADER_BYTES];
        bytes[..MAGIC.len()].copy_from_slice(&MAGIC);
        bytes[MAGIC.len()] = VERSION;
        bytes[MAGIC.len() + 1] = suite as u8;
        bytes[PREFIX_BYTES..suite.header_len()].copy_from_slice(nonce);
        Ok(Self { suite, bytes })
    }

    /// Use these exact bytes as the associated data when sealing.
    pub fn authenticated_header(&self) -> &[u8] {
        &self.bytes[..self.suite.header_len()]
    }

    pub fn encoded_len(&self, ciphertext_len: usize) -> Result<usize, Error> {
        ciphertext_len
            .checked_add(self.suite.header_len() + TAG_BYTES)
            .ok_or(Error::LengthOverflow)
    }

    /// Write the header, ciphertext and tag. The returned slice holds one envelope.
    /// A length error leaves the output buffer unchanged.
    pub fn encode<'out>(
        &self,
        ciphertext: &[u8],
        tag: &[u8; TAG_BYTES],
        output: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let needed = self.encoded_len(ciphertext.len())?;
        let packet = output
            .get_mut(..needed)
            .ok_or(Error::OutputTooSmall { needed })?;
        let (header, body) = packet.split_at_mut(self.suite.header_len());
        let (encoded_ciphertext, encoded_tag) = body.split_at_mut(ciphertext.len());
        header.copy_from_slice(self.authenticated_header());
        encoded_ciphertext.copy_from_slice(ciphertext);
        encoded_tag.copy_from_slice(tag);
        Ok(packet)
    }
}

/// Borrowed fields of one structurally valid envelope. Treat them as unauthenticated
/// until the AEAD accepts the exact header, ciphertext and tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope<'a> {
    suite: Suite,
    packet: &'a [u8],
    tag: &'a [u8; TAG_BYTES],
}

impl<'a> Envelope<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        let prefix = packet
            .first_chunk::<PREFIX_BYTES>()
            .ok_or(Error::Truncated)?;
        if prefix[..MAGIC.len()] != MAGIC {
            return Err(Error::InvalidMagic);
        }
        let version = prefix[MAGIC.len()];
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let suite = Suite::from_byte(prefix[MAGIC.len() + 1])?;
        let body = packet.get(suite.header_len()..).ok_or(Error::Truncated)?;
        let tag = body.last_chunk::<TAG_BYTES>().ok_or(Error::Truncated)?;
        Ok(Self { suite, packet, tag })
    }

    pub const fn suite(&self) -> Suite {
        self.suite
    }

    pub fn nonce(&self) -> &'a [u8] {
        &self.authenticated_header()[PREFIX_BYTES..]
    }

    /// The original encoded header bytes to supply as AEAD associated data.
    pub fn authenticated_header(&self) -> &'a [u8] {
        &self.packet[..self.suite.header_len()]
    }

    pub fn ciphertext(&self) -> &'a [u8] {
        &self.packet[self.suite.header_len()..self.packet.len() - TAG_BYTES]
    }

    pub const fn tag(&self) -> &'a [u8; TAG_BYTES] {
        self.tag
    }

    pub fn ciphertext_and_tag(&self) -> &'a [u8] {
        &self.packet[self.suite.header_len()..]
    }
}
