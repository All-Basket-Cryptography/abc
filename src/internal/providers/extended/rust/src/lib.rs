#![no_std]
#![forbid(unsafe_code)]

//! Fixed-profile Rust APIs. Input lengths are measured in bytes.
//! Provider versions and backend boundaries are recorded in Cargo.lock.

macro_rules! hash_profile {
    ($module:ident, $hash:path, $bytes:literal) => {
        pub mod $module {
            use sha2::Digest;

            pub const OUTPUT_BYTES: usize = $bytes;

            pub fn digest(input: &[u8]) -> [u8; OUTPUT_BYTES] {
                <$hash>::digest(input).into()
            }
        }
    };
}

hash_profile!(sha224, sha2::Sha224, 28);
hash_profile!(sha384, sha2::Sha384, 48);
hash_profile!(sha512_224, sha2::Sha512_224, 28);
hash_profile!(sha512_256, sha2::Sha512_256, 32);
hash_profile!(sha3_224, sha3::Sha3_224, 28);
hash_profile!(sha3_384, sha3::Sha3_384, 48);
hash_profile!(sha3_512, sha3::Sha3_512, 64);
hash_profile!(blake2s, blake2::Blake2s256, 32);

pub mod shake128 {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::Shake128;

    /// Write the requested number of SHAKE128 output bytes, including zero.
    pub fn digest(input: &[u8], output: &mut [u8]) {
        let mut state = Shake128::default();
        state.update(input);
        state.finalize_xof().read(output);
    }
}

macro_rules! hmac_profile {
    ($module:ident, $hash:path, $bytes:literal) => {
        pub mod $module {
            use hmac::{Hmac, Mac};

            pub const TAG_BYTES: usize = $bytes;

            fn authenticate_state(key: &[u8], input: &[u8]) -> Hmac<$hash> {
                let mut state =
                    Hmac::<$hash>::new_from_slice(key).expect("HMAC admits any key length");
                state.update(input);
                state
            }

            pub fn authenticate(key: &[u8], input: &[u8]) -> [u8; TAG_BYTES] {
                authenticate_state(key, input)
                    .finalize()
                    .into_bytes()
                    .into()
            }

            /// Ask the provider to compare the full-length tag.
            pub fn verify(key: &[u8], input: &[u8], tag: &[u8; TAG_BYTES]) -> bool {
                authenticate_state(key, input).verify_slice(tag).is_ok()
            }
        }
    };
}

hmac_profile!(hmac_sha384, sha2::Sha384, 48);
hmac_profile!(hmac_sha512, sha2::Sha512, 64);
hmac_profile!(hmac_sha3_256, sha3::Sha3_256, 32);
hmac_profile!(hmac_sha3_512, sha3::Sha3_512, 64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeriveError {
    InvalidIterationCount,
    InvalidOutputLength,
}

impl core::fmt::Display for DeriveError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidIterationCount => "the iteration count is outside 1..=2147483647",
            Self::InvalidOutputLength => "the output length is outside the profile domain",
        })
    }
}

impl core::error::Error for DeriveError {}

macro_rules! hkdf_profile {
    ($module:ident, $hash:path, $bytes:literal) => {
        pub mod $module {
            use super::DeriveError;
            use hkdf::Hkdf;

            pub const MAX_OUTPUT_BYTES: usize = 255 * $bytes;

            /// HKDF-Extract followed by HKDF-Expand. The output slice sets L.
            pub fn derive(
                ikm: &[u8],
                salt: &[u8],
                info: &[u8],
                output: &mut [u8],
            ) -> Result<(), DeriveError> {
                if output.len() > MAX_OUTPUT_BYTES {
                    return Err(DeriveError::InvalidOutputLength);
                }
                Hkdf::<$hash>::new(Some(salt), ikm)
                    .expand(info, output)
                    .map_err(|_| DeriveError::InvalidOutputLength)
            }
        }
    };
}

hkdf_profile!(hkdf_sha384, sha2::Sha384, 48);
hkdf_profile!(hkdf_sha512, sha2::Sha512, 64);

macro_rules! pbkdf2_profile {
    ($module:ident, $hash:path) => {
        pub mod $module {
            use super::DeriveError;

            // These profile limits also fit JVM and other signed-integer providers.
            pub const MAX_ITERATIONS: u32 = i32::MAX as u32;
            pub const MAX_OUTPUT_BYTES: usize = i32::MAX as usize / 8;

            /// Derive a positive number of bytes using the supplied work factor.
            pub fn derive(
                password: &[u8],
                salt: &[u8],
                iterations: u32,
                output: &mut [u8],
            ) -> Result<(), DeriveError> {
                if iterations == 0 || iterations > MAX_ITERATIONS {
                    return Err(DeriveError::InvalidIterationCount);
                }
                if output.is_empty() || output.len() > MAX_OUTPUT_BYTES {
                    return Err(DeriveError::InvalidOutputLength);
                }
                pbkdf2::pbkdf2_hmac::<$hash>(password, salt, iterations, output);
                Ok(())
            }
        }
    };
}

pbkdf2_profile!(pbkdf2_hmac_sha384, sha2::Sha384);
pbkdf2_profile!(pbkdf2_hmac_sha512, sha2::Sha512);

macro_rules! aes_profile {
    ($module:ident, $cipher:path, $bytes:literal) => {
        pub mod $module {
            use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

            pub const KEY_BYTES: usize = $bytes;
            pub const BLOCK_BYTES: usize = 16;

            /// Encrypt one block. Applications needing message protection need an AEAD.
            pub fn encrypt(key: &[u8; KEY_BYTES], input: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
                let mut block = (*input).into();
                <$cipher>::new(key.into()).encrypt_block(&mut block);
                block.into()
            }

            pub fn decrypt(key: &[u8; KEY_BYTES], input: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
                let mut block = (*input).into();
                <$cipher>::new(key.into()).decrypt_block(&mut block);
                block.into()
            }
        }
    };
}

aes_profile!(aes128, aes::Aes128, 16);
aes_profile!(aes192, aes::Aes192, 24);

pub mod aes128_gcm {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::Aes128Gcm;

    pub const KEY_BYTES: usize = 16;
    pub const NONCE_BYTES: usize = 12;
    pub const TAG_BYTES: usize = 16;
    pub const MAX_MESSAGE_BYTES: u64 = (u32::MAX as u64 - 1) * 16;
    pub const MAX_AAD_BYTES: u64 = u64::MAX / 8;

    const _: () = {
        assert!(MAX_MESSAGE_BYTES == aes_gcm::P_MAX);
        assert!(MAX_AAD_BYTES == aes_gcm::A_MAX);
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error {
        MessageTooLong,
        AssociatedDataTooLong,
        AuthenticationFailed,
    }

    impl core::fmt::Display for Error {
        fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str(match self {
                Self::MessageTooLong => "GCM payload exceeds the counter domain",
                Self::AssociatedDataTooLong => "GCM associated data exceeds the bit-length domain",
                Self::AuthenticationFailed => "GCM tag verification failed",
            })
        }
    }

    impl core::error::Error for Error {}

    /// Encrypt in place. Nonces must be unique for every encryption under one key.
    pub fn seal_in_place(
        key: &[u8; KEY_BYTES],
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; TAG_BYTES], Error> {
        check_lengths(aad.len() as u64, data.len() as u64)?;
        Aes128Gcm::new(key.into())
            .encrypt_inout_detached(nonce.into(), aad, data.into())
            .map(Into::into)
            .map_err(|_| Error::MessageTooLong)
    }

    /// Authenticate the full tag before writing plaintext into the input buffer.
    pub fn open_in_place(
        key: &[u8; KEY_BYTES],
        nonce: &[u8; NONCE_BYTES],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; TAG_BYTES],
    ) -> Result<(), Error> {
        check_lengths(aad.len() as u64, data.len() as u64)?;
        Aes128Gcm::new(key.into())
            .decrypt_inout_detached(nonce.into(), aad, data.into(), tag.into())
            .map_err(|_| Error::AuthenticationFailed)
    }

    fn check_lengths(aad: u64, data: u64) -> Result<(), Error> {
        if data > MAX_MESSAGE_BYTES {
            return Err(Error::MessageTooLong);
        }
        if aad > MAX_AAD_BYTES {
            return Err(Error::AssociatedDataTooLong);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn encoded_length_limits() {
            assert_eq!(check_lengths(MAX_AAD_BYTES, MAX_MESSAGE_BYTES), Ok(()));
            assert_eq!(
                check_lengths(0, MAX_MESSAGE_BYTES + 1),
                Err(Error::MessageTooLong)
            );
            assert_eq!(
                check_lengths(MAX_AAD_BYTES + 1, 0),
                Err(Error::AssociatedDataTooLong)
            );
        }
    }
}
